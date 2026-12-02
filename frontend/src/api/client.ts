import type {
  CreateScanRequest,
  FindingResponse,
  FindingsFilterParams,
  FindingsListResponse,
  GitHubReposResponse,
  HealthResponse,
  ProblemDetail,
  RulesListResponse,
  ScanCancelResponse,
  ScanDeleteResponse,
  ScanResponse,
  ScansListResponse,
  ScanTelemetryEvent,
  UpdateTriageRequest,
} from '../types/leakwatch';

export class ApiError extends Error {
  readonly status: number;
  readonly title: string;
  readonly detail: string;
  readonly type: string;

  constructor(problem: Partial<ProblemDetail> & { status: number }) {
    const detail = problem.detail || problem.title || `Request failed (${problem.status})`;
    super(detail);
    this.name = 'ApiError';
    this.status = problem.status;
    this.title = problem.title || 'Request Failed';
    this.detail = detail;
    this.type = problem.type || 'about:blank';
  }
}

async function parseErrorResponse(res: Response): Promise<ApiError> {
  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('json')) {
    try {
      const payload = (await res.json()) as Partial<ProblemDetail>;
      return new ApiError({
        status: payload.status ?? res.status,
        title: payload.title ?? res.statusText,
        detail: payload.detail ?? res.statusText,
        type: payload.type ?? 'about:blank',
        instance: payload.instance,
      });
    } catch {
      // Fallback to plain status message below
    }
  }
  const text = await res.text().catch(() => '');
  return new ApiError({
    status: res.status,
    title: res.statusText || 'HTTP Error',
    detail: text || `Request failed with HTTP ${res.status}`,
  });
}

async function requestJson<T>(input: string, init?: RequestInit): Promise<T> {
  const res = await fetch(input, {
    ...init,
    headers: {
      Accept: 'application/json',
      ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init?.headers ?? {}),
    },
  });
  if (!res.ok) {
    throw await parseErrorResponse(res);
  }
  return (await res.json()) as T;
}

export async function getHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>('/api/v1/health');
}

export async function getRules(): Promise<RulesListResponse> {
  return requestJson<RulesListResponse>('/api/v1/rules');
}

export async function listGitHubRepos(
  owner: string,
  githubToken?: string | null,
): Promise<GitHubReposResponse> {
  const params = new URLSearchParams({ owner: owner.trim() });
  const headers: Record<string, string> = {};
  if (githubToken && githubToken.trim()) {
    headers['X-GitHub-Token'] = githubToken.trim();
  }
  return requestJson<GitHubReposResponse>(`/api/v1/github/repos?${params.toString()}`, {
    headers,
  });
}

export async function createScan(payload: CreateScanRequest): Promise<ScanResponse> {
  return requestJson<ScanResponse>('/api/v1/scans', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function listScans(limit = 50, offset = 0): Promise<ScansListResponse> {
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  return requestJson<ScansListResponse>(`/api/v1/scans?${params.toString()}`);
}

export async function getScan(scanId: string): Promise<ScanResponse> {
  return requestJson<ScanResponse>(`/api/v1/scans/${encodeURIComponent(scanId)}`);
}

export async function cancelScan(scanId: string): Promise<ScanCancelResponse> {
  return requestJson<ScanCancelResponse>(`/api/v1/scans/${encodeURIComponent(scanId)}/cancel`, {
    method: 'POST',
  });
}

export async function deleteScan(scanId: string): Promise<ScanDeleteResponse> {
  return requestJson<ScanDeleteResponse>(`/api/v1/scans/${encodeURIComponent(scanId)}`, {
    method: 'DELETE',
  });
}

export async function listScanFindings(
  scanId: string,
  filters: FindingsFilterParams = {},
): Promise<FindingsListResponse> {
  const params = new URLSearchParams();
  if (filters.status) params.set('status', filters.status);
  if (filters.confidence) params.set('confidence', filters.confidence);
  if (filters.severity) params.set('severity', filters.severity);
  if (filters.provider) params.set('provider', filters.provider);
  if (filters.triage_state) params.set('triage_state', filters.triage_state);
  if (filters.q) params.set('q', filters.q);
  params.set('limit', String(filters.limit ?? 200));
  params.set('offset', String(filters.offset ?? 0));

  return requestJson<FindingsListResponse>(
    `/api/v1/scans/${encodeURIComponent(scanId)}/findings?${params.toString()}`,
  );
}

export async function updateFindingTriage(
  findingId: number,
  payload: UpdateTriageRequest,
): Promise<FindingResponse> {
  return requestJson<FindingResponse>(`/api/v1/findings/${findingId}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  });
}

export function getExportUrl(scanId: string, format: 'json' | 'html' | 'csv' | 'sarif'): string {
  return `/api/v1/scans/${encodeURIComponent(scanId)}/export?format=${format}`;
}

export function getPreCommitHookUrl(format: 'sh' | 'yaml'): string {
  return `/api/v1/hooks/pre-commit?format=${format}`;
}

export async function fetchPreCommitHookText(format: 'sh' | 'yaml'): Promise<string> {
  const res = await fetch(getPreCommitHookUrl(format));
  if (!res.ok) {
    throw await parseErrorResponse(res);
  }
  return res.text();
}

export interface ScanSubscriptionOptions {
  onEvent: (event: ScanTelemetryEvent) => void;
  onError?: (err: Error) => void;
  onClose?: () => void;
}

export function subscribeToScan(
  scanId: string,
  options: ScanSubscriptionOptions,
): () => void {
  let closedByCaller = false;
  let reconnectTimer: number | null = null;
  let activeSocket: WebSocket | null = null;
  let attempts = 0;

  const connect = () => {
    if (closedByCaller) return;
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${window.location.host}/ws/scans/${encodeURIComponent(scanId)}`;
    const ws = new WebSocket(wsUrl);
    activeSocket = ws;

    ws.onmessage = (msg) => {
      try {
        const parsed = JSON.parse(String(msg.data)) as ScanTelemetryEvent;
        attempts = 0;
        options.onEvent(parsed);
        if (
          parsed.status === 'COMPLETED' ||
          parsed.status === 'FAILED' ||
          parsed.status === 'CANCELLED'
        ) {
          closedByCaller = true;
          ws.close(1000);
        }
      } catch (err) {
        options.onError?.(err instanceof Error ? err : new Error('Invalid telemetry message'));
      }
    };

    ws.onerror = () => {
      options.onError?.(new Error('WebSocket telemetry connection interrupted'));
    };

    ws.onclose = (ev) => {
      if (closedByCaller || ev.code === 1000 || ev.code === 4404) {
        options.onClose?.();
        return;
      }
      if (attempts < 4) {
        attempts += 1;
        const delayMs = Math.min(2500, 400 * attempts);
        reconnectTimer = window.setTimeout(connect, delayMs);
      } else {
        options.onClose?.();
      }
    };
  };

  connect();

  return () => {
    closedByCaller = true;
    if (reconnectTimer !== null) {
      window.clearTimeout(reconnectTimer);
    }
    if (activeSocket && activeSocket.readyState <= WebSocket.OPEN) {
      activeSocket.close(1000);
    }
  };
}
