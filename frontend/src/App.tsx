import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Button } from '@animate-ui/react/primitives/buttons/button';
import {
  Tabs,
  TabsHighlight,
  TabsHighlightItem,
  TabsList,
  TabsTrigger,
} from '@animate-ui/react/primitives/tabs';
import { scale, spring } from '@animate-ui/react/utils/motion';
import {
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  BarChart3,
  BookOpen,
  ChevronRight,
  Download,
  FileCode2,
  Flame,
  GitCommitHorizontal,
  ListFilter,
  Loader2,
  Plus,
  RefreshCw,
  Shield,
  ShieldCheck,
  Square,
  X,
} from 'lucide-react';
import {
  ApiError,
  cancelScan,
  createScan,
  deleteScan,
  getExportUrl,
  getRules,
  getScan,
  listScanFindings,
  listScans,
  subscribeToScan,
  updateFindingTriage,
} from './api/client';
import { LifecycleBadge, SeverityBadge } from './components/Badges';
import { CommitTimelineChart } from './components/CommitTimelineChart';
import { EmptyState } from './components/EmptyState';
import { ExposureDonutChart } from './components/ExposureDonutChart';
import { FindingDrawer } from './components/FindingDrawer';
import { FindingsTable, type QuickFilterKey } from './components/FindingsTable';
import { HookGeneratorDialog } from './components/HookGeneratorDialog';
import { KpiStrip } from './components/KpiStrip';
import { RulesCatalogPanel } from './components/RulesCatalogPanel';
import { ScanHistoryRail } from './components/ScanHistoryRail';
import { ScanLauncherDialog } from './components/ScanLauncherDialog';
import { LandingPage } from './pages/LandingPage';
import { formatShortTimestamp } from './utils/format';
import type {
  CreateScanRequest,
  FindingResponse,
  FindingsFilterParams,
  RuleCatalogItem,
  ScanResponse,
  ScanTelemetryEvent,
  TriageState,
} from './types/leakwatch';

type AppRoute = 'landing' | 'auditor';
type WorkloadTab = 'overview' | 'findings' | 'timeline';

const STATUS_PRIORITY: Record<string, number> = {
  ACTIVE: 0,
  ZOMBIE: 1,
  WORKING_TREE: 2,
};

const SEVERITY_PRIORITY: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

function compareFindingsPriority(a: FindingResponse, b: FindingResponse): number {
  const statusDiff = (STATUS_PRIORITY[a.status] ?? 9) - (STATUS_PRIORITY[b.status] ?? 9);
  if (statusDiff !== 0) return statusDiff;
  const sevDiff =
    (SEVERITY_PRIORITY[a.severity.toUpperCase()] ?? 9) -
    (SEVERITY_PRIORITY[b.severity.toUpperCase()] ?? 9);
  if (sevDiff !== 0) return sevDiff;
  return b.entropy - a.entropy;
}

function resolveRoute(pathname: string): AppRoute {
  const normalized = pathname.replace(/\/+$/, '') || '/';
  if (normalized === '/auditor' || normalized === '/app') {
    return 'auditor';
  }
  return 'landing';
}

export function App() {
  const [route, setRoute] = useState<AppRoute>(() =>
    typeof window !== 'undefined' ? resolveRoute(window.location.pathname) : 'landing',
  );

  const [rules, setRules] = useState<RuleCatalogItem[]>([]);
  const [rulesCount, setRulesCount] = useState<number>(30);
  const [scans, setScans] = useState<ScanResponse[]>([]);
  const [activeScanId, setActiveScanId] = useState<string | null>(null);
  const [activeScan, setActiveScan] = useState<ScanResponse | null>(null);
  const [findings, setFindings] = useState<FindingResponse[]>([]);
  const [overviewFindings, setOverviewFindings] = useState<FindingResponse[]>([]);
  const [findingsTotal, setFindingsTotal] = useState(0);
  const [workloadTab, setWorkloadTab] = useState<WorkloadTab>('overview');

  const [initialLoading, setInitialLoading] = useState(true);
  const [scanLoading, setScanLoading] = useState(false);
  const [findingsLoading, setFindingsLoading] = useState(false);
  const [launchingDemo, setLaunchingDemo] = useState(false);
  const [cancellingScan, setCancellingScan] = useState(false);
  const [deletingScanId, setDeletingScanId] = useState<string | null>(null);
  const [updatingFindingId, setUpdatingFindingId] = useState<number | null>(null);

  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [liveTelemetry, setLiveTelemetry] = useState<ScanTelemetryEvent | null>(null);

  const [railCollapsed, setRailCollapsed] = useState(false);
  const [launcherOpen, setLauncherOpen] = useState(false);
  const [hookDialogOpen, setHookDialogOpen] = useState(false);
  const [selectedFinding, setSelectedFinding] = useState<FindingResponse | null>(null);

  const [quickFilter, setQuickFilter] = useState<QuickFilterKey>('ALL');
  const [selectedProvider, setSelectedProvider] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [debouncedQuery, setDebouncedQuery] = useState('');

  const activeScanIdRef = useRef<string | null>(null);
  activeScanIdRef.current = activeScanId;

  const navigate = useCallback((targetPath: '/' | '/auditor') => {
    const nextRoute = resolveRoute(targetPath);
    if (window.location.pathname !== targetPath) {
      window.history.pushState({}, '', targetPath);
    }
    setRoute(nextRoute);
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, []);

  useEffect(() => {
    const onPopState = () => {
      setRoute(resolveRoute(window.location.pathname));
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedQuery(searchQuery.trim());
    }, 150);
    return () => window.clearTimeout(timer);
  }, [searchQuery]);

  const refreshScansList = useCallback(async () => {
    const res = await listScans(50, 0);
    setScans(res.scans);
    return res.scans;
  }, []);

  const fetchFindingsForScan = useCallback(
    async (scanId: string, filters: FindingsFilterParams) => {
      setFindingsLoading(true);
      try {
        const res = await listScanFindings(scanId, { ...filters, limit: 500, offset: 0 });
        if (activeScanIdRef.current !== scanId) return;
        setFindings(res.findings);
        setFindingsTotal(res.total);
        const hasAnyFilter = Boolean(
          filters.status ||
            filters.confidence ||
            filters.triage_state ||
            filters.provider ||
            filters.q,
        );
        if (!hasAnyFilter) {
          setOverviewFindings(res.findings);
        }
      } catch (err) {
        if (activeScanIdRef.current !== scanId) return;
        setErrorBanner(
          err instanceof ApiError ? err.detail : 'Failed to load findings for this scan.',
        );
      } finally {
        if (activeScanIdRef.current === scanId) {
          setFindingsLoading(false);
        }
      }
    },
    [],
  );

  // Initial bootstrap: rules catalog + scans
  useEffect(() => {
    let mounted = true;
    const bootstrap = async () => {
      setInitialLoading(true);
      try {
        const [rulesRes, scansRes] = await Promise.all([
          getRules().catch(() => null),
          listScans(50, 0),
        ]);
        if (!mounted) return;
        if (rulesRes) {
          setRules(rulesRes.rules);
          setRulesCount(rulesRes.total);
        }
        setScans(scansRes.scans);
        if (scansRes.scans.length > 0 && scansRes.scans[0]) {
          setActiveScanId(scansRes.scans[0].id);
        }
      } catch (err) {
        if (!mounted) return;
        setErrorBanner(
          err instanceof ApiError
            ? err.detail
            : 'Unable to reach LeakWatch backend API.',
        );
      } finally {
        if (mounted) setInitialLoading(false);
      }
    };
    void bootstrap();
    return () => {
      mounted = false;
    };
  }, []);

  // Load selected scan details whenever activeScanId changes
  useEffect(() => {
    if (!activeScanId) {
      setActiveScan(null);
      setFindings([]);
      setOverviewFindings([]);
      setFindingsTotal(0);
      setLiveTelemetry(null);
      setScanLoading(false);
      return;
    }

    let cancelled = false;
    setScanLoading(true);
    setActiveScan((curr) => (curr && curr.id === activeScanId ? curr : null));
    setFindings([]);
    setOverviewFindings([]);
    setFindingsTotal(0);
    setLiveTelemetry(null);
    setSelectedFinding(null);
    setSelectedProvider(null);
    setQuickFilter('ALL');
    setSearchQuery('');
    setDebouncedQuery('');
    setWorkloadTab('overview');

    const loadScan = async () => {
      try {
        const scanData = await getScan(activeScanId);
        if (cancelled) return;
        setActiveScan(scanData);
      } catch (err) {
        if (cancelled) return;
        setErrorBanner(
          err instanceof ApiError ? err.detail : 'Failed to load scan details.',
        );
      } finally {
        if (!cancelled) setScanLoading(false);
      }
    };

    void loadScan();
    return () => {
      cancelled = true;
    };
  }, [activeScanId]);

  const currentFilters = useMemo<FindingsFilterParams>(() => {
    const params: FindingsFilterParams = {};
    if (quickFilter === 'ACTIVE' || quickFilter === 'ZOMBIE' || quickFilter === 'WORKING_TREE') {
      params.status = quickFilter;
    } else if (quickFilter === 'HIGH_CONFIDENCE') {
      params.confidence = 'HIGH';
    } else if (quickFilter === 'SUPPRESSED') {
      params.triage_state = 'FALSE_POSITIVE';
    }
    if (selectedProvider) {
      params.provider = selectedProvider;
    }
    if (debouncedQuery) {
      params.q = debouncedQuery;
    }
    return params;
  }, [quickFilter, selectedProvider, debouncedQuery]);

  // Fetch findings whenever activeScan reaches terminal state or filters change
  useEffect(() => {
    if (!activeScanId || !activeScan || activeScan.id !== activeScanId) return;
    if (activeScan.status === 'PENDING' || activeScan.status === 'RUNNING') return;
    void fetchFindingsForScan(activeScanId, currentFilters);
  }, [activeScanId, activeScan?.id, activeScan?.status, currentFilters, fetchFindingsForScan]);

  const refreshActiveScan = useCallback(async (targetId: string): Promise<ScanResponse | null> => {
    try {
      const fresh = await getScan(targetId);
      if (activeScanIdRef.current !== targetId) return null;
      setActiveScan(fresh);
      setScans((prev) => prev.map((s) => (s.id === fresh.id ? fresh : s)));
      return fresh;
    } catch (err) {
      if (activeScanIdRef.current === targetId) {
        setErrorBanner(
          err instanceof ApiError ? err.detail : 'Failed to refresh scan status.',
        );
      }
      return null;
    }
  }, []);

  // Subscribe to WebSocket live telemetry for active scans with polling fallback
  useEffect(() => {
    if (!activeScanId || !activeScan || activeScan.id !== activeScanId) return;
    if (activeScan.status !== 'PENDING' && activeScan.status !== 'RUNNING') {
      return;
    }

    let disposed = false;
    let terminalReceived = false;
    let pollTimer: number | null = null;
    let pollAttempts = 0;

    const stopPolling = () => {
      if (pollTimer !== null) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
    };

    const pollOnce = async () => {
      if (disposed) return;
      const fresh = await refreshActiveScan(activeScanId);
      if (
        fresh &&
        (fresh.status === 'COMPLETED' ||
          fresh.status === 'FAILED' ||
          fresh.status === 'CANCELLED')
      ) {
        terminalReceived = true;
        stopPolling();
      }
    };

    const startFallbackPolling = () => {
      if (disposed || terminalReceived || pollTimer !== null) return;
      void pollOnce();
      pollTimer = window.setInterval(() => {
        pollAttempts += 1;
        if (pollAttempts > 120) {
          stopPolling();
          return;
        }
        void pollOnce();
      }, 1500);
    };

    const unsubscribe = subscribeToScan(activeScanId, {
      onEvent: (event) => {
        if (disposed) return;
        setLiveTelemetry(event);
        if (event.scan) {
          setActiveScan(event.scan);
          setScans((prev) =>
            prev.map((s) => (s.id === event.scan!.id ? event.scan! : s)),
          );
        }
        const status = event.status ?? event.scan?.status;
        if (status === 'COMPLETED' || status === 'FAILED' || status === 'CANCELLED') {
          terminalReceived = true;
          stopPolling();
          void refreshActiveScan(activeScanId);
        }
      },
      onError: () => {
        if (!disposed) {
          void pollOnce();
        }
      },
      onClose: () => {
        if (!disposed && !terminalReceived) {
          startFallbackPolling();
        }
      },
    });

    return () => {
      disposed = true;
      unsubscribe();
      stopPolling();
    };
  }, [activeScanId, activeScan?.id, activeScan?.status, refreshActiveScan]);

  const handleLaunchScan = async (payload: CreateScanRequest) => {
    setErrorBanner(null);
    const created = await createScan(payload);
    setScans((prev) => [created, ...prev.filter((s) => s.id !== created.id)]);
    setActiveScan(created);
    setActiveScanId(created.id);
    setFindings([]);
    setFindingsTotal(0);
  };

  const handleLaunchDemo = async () => {
    setLaunchingDemo(true);
    setErrorBanner(null);
    try {
      await handleLaunchScan({
        target_type: 'demo',
        target: 'demo',
        max_commits: 500,
        include_low_confidence: false,
        scan_working_tree: true,
      });
    } catch (err) {
      setErrorBanner(
        err instanceof ApiError ? err.detail : 'Failed to start demo repository audit.',
      );
    } finally {
      setLaunchingDemo(false);
    }
  };

  const handleLaunchDemoAndOpen = async () => {
    navigate('/auditor');
    await handleLaunchDemo();
  };

  const handleCancelActiveScan = async () => {
    if (!activeScanId) return;
    setCancellingScan(true);
    try {
      await cancelScan(activeScanId);
      const fresh = await getScan(activeScanId);
      setActiveScan(fresh);
      await refreshScansList();
    } catch (err) {
      setErrorBanner(
        err instanceof ApiError ? err.detail : 'Failed to cancel active scan.',
      );
    } finally {
      setCancellingScan(false);
    }
  };

  const handleDeleteScan = async (scanId: string) => {
    setDeletingScanId(scanId);
    setErrorBanner(null);
    try {
      await deleteScan(scanId);
      const remaining = scans.filter((s) => s.id !== scanId);
      setScans(remaining);
      if (activeScanId === scanId) {
        setActiveScanId(remaining[0]?.id ?? null);
      }
    } catch (err) {
      setErrorBanner(
        err instanceof ApiError ? err.detail : 'Failed to delete scan.',
      );
    } finally {
      setDeletingScanId(null);
    }
  };

  const handleUpdateTriage = async (
    findingId: number,
    triageState: TriageState,
    persistSuppression: boolean,
    reason?: string,
  ) => {
    setUpdatingFindingId(findingId);
    setErrorBanner(null);
    try {
      const updated = await updateFindingTriage(findingId, {
        triage_state: triageState,
        persist_suppression: persistSuppression,
        reason: reason || null,
      });
      setFindings((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
      setOverviewFindings((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
      setSelectedFinding((curr) => (curr?.id === updated.id ? updated : curr));
    } catch (err) {
      setErrorBanner(
        err instanceof ApiError ? err.detail : 'Failed to update finding triage state.',
      );
    } finally {
      setUpdatingFindingId(null);
    }
  };

  const priorityLeaks = useMemo(() => {
    const source = overviewFindings.length > 0 ? overviewFindings : findings;
    return [...source].sort(compareFindingsPriority).slice(0, 4);
  }, [overviewFindings, findings]);

  const sortedProviders = useMemo(() => {
    const list = activeScan?.provider_breakdown ?? [];
    return [...list].sort((a, b) => b.count - a.count);
  }, [activeScan?.provider_breakdown]);

  const recentCommits = useMemo(() => {
    const list = activeScan?.timeline ?? [];
    return [...list].reverse();
  }, [activeScan?.timeline]);

  const hasActiveFilters =
    quickFilter !== 'ALL' || selectedProvider !== null || searchQuery.trim().length > 0;

  if (route === 'landing') {
    return (
      <LandingPage
        onOpenAuditor={() => navigate('/auditor')}
        onLaunchDemoAndOpen={() => void handleLaunchDemoAndOpen()}
        isLaunchingDemo={launchingDemo}
        rulesCount={rulesCount}
      />
    );
  }

  const displayedScan =
    activeScan && activeScan.id === activeScanId ? activeScan : null;

  const isScanLive =
    displayedScan?.status === 'PENDING' || displayedScan?.status === 'RUNNING';

  const progressCommitsScanned =
    liveTelemetry?.commits_scanned ?? displayedScan?.commits_scanned ?? 0;
  const progressTotalCommits =
    liveTelemetry?.total_commits ?? displayedScan?.total_commits ?? 0;
  const progressPct =
    progressTotalCommits > 0
      ? Math.min(100, Math.round((progressCommitsScanned / progressTotalCommits) * 100))
      : 0;

  return (
    <div className="min-h-screen w-full overflow-x-clip bg-[#F4F4F5] p-2 sm:p-3">
      {/* Main App Shell matching Lighter SaaS Dashboard Architecture */}
      <div className="mx-auto flex min-h-[calc(100vh-1.5rem)] max-w-[1520px] flex-col overflow-hidden rounded-[24px] border border-[#E4E4E7] bg-[#FAFAFA] shadow-sm lg:flex-row">
        <ScanHistoryRail
          scans={scans}
          activeScanId={activeScanId}
          collapsed={railCollapsed}
          onToggleCollapse={() => setRailCollapsed((c) => !c)}
          onSelectScan={(id) => {
            setErrorBanner(null);
            setActiveScanId(id);
          }}
          onDeleteScan={(id) => void handleDeleteScan(id)}
          deletingScanId={deletingScanId}
          onBackToLanding={() => navigate('/')}
          onOpenNewScan={() => setLauncherOpen(true)}
          onOpenHookDialog={() => setHookDialogOpen(true)}
        />

        <div className="flex min-w-0 flex-1 flex-col">
          {/* Crisp Top Header Bar inside White/FAFAFA Workspace */}
          <header className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E4E4E7] bg-white px-5 py-4 sm:px-7">
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => navigate('/')}
                aria-label="Back to LeakWatch explainer overview"
                className="inline-flex h-8 w-8 cursor-pointer items-center justify-center rounded-full border border-[#E4E4E7] bg-[#FAFAFA] text-[#52525C] transition-colors hover:border-[#09090B]/40 hover:text-[#09090B] lg:hidden"
              >
                <ArrowLeft className="h-4 w-4" aria-hidden="true" />
              </button>
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-sm font-semibold text-[#09090B]">
                    Auditor Workload
                  </span>
                </div>
                <p className="text-xs text-[#71717B]">
                  Passive Git History &amp; Secret Auditor
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {displayedScan && displayedScan.status === 'COMPLETED' && (
                <>
                  <a
                    href={getExportUrl(displayedScan.id, 'json')}
                    download
                    className="inline-flex items-center gap-1.5 rounded-full border border-[#E4E4E7] bg-white px-3.5 py-1.5 text-xs font-medium text-[#27272A] transition-colors hover:border-[#09090B]/40 hover:text-[#09090B]"
                  >
                    <Download className="h-3.5 w-3.5 text-[#2559ED]" aria-hidden="true" />
                    Export JSON
                  </a>
                  <a
                    href={getExportUrl(displayedScan.id, 'html')}
                    download
                    className="inline-flex items-center gap-1.5 rounded-full border border-[#E4E4E7] bg-white px-3.5 py-1.5 text-xs font-medium text-[#27272A] transition-colors hover:border-[#09090B]/40 hover:text-[#09090B]"
                  >
                    <FileCode2 className="h-3.5 w-3.5 text-[#2559ED]" aria-hidden="true" />
                    Export HTML
                  </a>
                  <a
                    href={getExportUrl(displayedScan.id, 'csv')}
                    download
                    className="inline-flex items-center gap-1.5 rounded-full border border-[#E4E4E7] bg-white px-3.5 py-1.5 text-xs font-medium text-[#27272A] transition-colors hover:border-[#09090B]/40 hover:text-[#09090B]"
                  >
                    <Download className="h-3.5 w-3.5 text-[#2559ED]" aria-hidden="true" />
                    Export CSV
                  </a>
                  <a
                    href={getExportUrl(displayedScan.id, 'sarif')}
                    download
                    className="inline-flex items-center gap-1.5 rounded-full border border-[#E4E4E7] bg-white px-3.5 py-1.5 text-xs font-medium text-[#27272A] transition-colors hover:border-[#09090B]/40 hover:text-[#09090B]"
                  >
                    <ShieldCheck className="h-3.5 w-3.5 text-[#2559ED]" aria-hidden="true" />
                    Export SARIF
                  </a>
                </>
              )}

              <Button
                type="button"
                tapScale={scale.press}
                onClick={() => setHookDialogOpen(true)}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-[#E4E4E7] bg-white px-3.5 py-1.5 text-xs font-medium text-[#27272A] transition-colors hover:border-[#09090B]/40 lg:hidden"
              >
                <ShieldCheck className="h-3.5 w-3.5 text-[#16A34A]" aria-hidden="true" />
                Hook
              </Button>

              <Button
                type="button"
                tapScale={scale.press}
                onClick={() => setLauncherOpen(true)}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-full bg-[#09090B] px-4 py-1.5 text-xs font-semibold text-white shadow-xs transition-colors hover:bg-[#18181B]"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                New Scan
              </Button>
            </div>
          </header>

          <main className="min-w-0 flex-1 space-y-5 p-4 sm:p-6">
            {errorBanner && (
              <div
                role="alert"
                className="flex items-start justify-between gap-3 rounded-2xl border border-[#FECACA] bg-[#FEF2F2] px-4 py-3 text-xs text-[#DC2626]"
              >
                <div className="flex items-start gap-2.5">
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#DC2626]" aria-hidden="true" />
                  <span>{errorBanner}</span>
                </div>
                <button
                  type="button"
                  onClick={() => setErrorBanner(null)}
                  aria-label="Dismiss error alert"
                  className="cursor-pointer rounded-full p-0.5 text-[#DC2626] hover:bg-[#FECACA]/40"
                >
                  <X className="h-4 w-4" aria-hidden="true" />
                </button>
              </div>
            )}

            {initialLoading || (activeScanId !== null && !displayedScan && !errorBanner) ? (
              <div className="space-y-4">
                <KpiStrip scan={null} loading />
                <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1.35fr_1fr]">
                  <CommitTimelineChart timeline={[]} loading />
                  <ExposureDonutChart
                    scan={null}
                    breakdown={[]}
                    onSelectProvider={() => {}}
                    onViewAllFindings={() => {}}
                    loading
                  />
                </div>
              </div>
            ) : !displayedScan ? (
              <EmptyState
                onLaunchDemo={() => void handleLaunchDemo()}
                onOpenNewScan={() => setLauncherOpen(true)}
                isLaunchingDemo={launchingDemo}
              />
            ) : (
              <>
                {/* Active Target Header Card + Segmented View Switcher */}
                <div className="rounded-2xl border border-[#E4E4E7] bg-white px-5 py-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="flex h-7 w-7 items-center justify-center rounded-xl bg-[#F4F4F5] text-[#09090B]">
                          <Shield className="h-4 w-4 text-[#2559ED]" aria-hidden="true" />
                        </span>
                        <h1 className="truncate text-lg font-semibold tracking-tight text-[#09090B]">
                          {displayedScan.repository_label}
                        </h1>
                        <span className="rounded-full border border-[#E4E4E7] bg-[#FAFAFA] px-2.5 py-0.5 font-mono text-[10px] font-medium uppercase text-[#52525C]">
                          {displayedScan.source_type}
                        </span>
                        {displayedScan.default_branch && (
                          <span className="rounded-full border border-[#BFDBFE] bg-[#EFF6FF] px-2.5 py-0.5 font-mono text-[10px] font-medium text-[#2559ED]">
                            {displayedScan.default_branch}
                          </span>
                        )}
                      </div>
                      <p className="mt-1 truncate font-mono text-xs text-[#71717B]">
                        {displayedScan.source_target}
                      </p>
                    </div>

                    <div className="flex items-center gap-2">
                      {isScanLive ? (
                        <Button
                          type="button"
                          disabled={cancellingScan}
                          tapScale={scale.press}
                          onClick={() => void handleCancelActiveScan()}
                          className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-[#FECACA] bg-[#FEF2F2] px-4 py-1.5 text-xs font-semibold text-[#DC2626] transition-colors hover:bg-[#FEE2E2] disabled:opacity-50"
                        >
                          <Square className="h-3 w-3 fill-current" aria-hidden="true" />
                          {cancellingScan ? 'Cancelling...' : 'Cancel Scan'}
                        </Button>
                      ) : (
                        <Button
                          type="button"
                          tapScale={scale.press}
                          onClick={() => {
                            if (activeScanId) {
                              void refreshActiveScan(activeScanId);
                              void fetchFindingsForScan(activeScanId, currentFilters);
                            }
                          }}
                          className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-[#E4E4E7] bg-[#FAFAFA] px-4 py-1.5 text-xs font-medium text-[#27272A] transition-colors hover:border-[#09090B]/40 hover:text-[#09090B]"
                        >
                          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                          Refresh
                        </Button>
                      )}
                    </div>
                  </div>

                  {/* Opixo-style Workspace Navigation Bar */}
                  <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-[#F4F4F5] pt-3.5">
                    <Tabs
                      value={workloadTab}
                      onValueChange={(val) => {
                        if (val === 'overview' || val === 'findings' || val === 'timeline') {
                          setWorkloadTab(val);
                        }
                      }}
                    >
                      <div className="inline-flex max-w-full rounded-2xl border border-[#E4E4E7] bg-[#FAFAFA] p-1 sm:rounded-full">
                        <TabsHighlight
                          transition={spring.press}
                          className="rounded-full bg-[#09090B]"
                        >
                          <TabsList className="inline-flex flex-wrap gap-1">
                            <TabsHighlightItem value="overview">
                              <TabsTrigger
                                value="overview"
                                className="relative z-10 inline-flex cursor-pointer items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium text-[#52525C] transition-colors data-[state=active]:bg-[#09090B] data-[state=active]:text-white"
                              >
                                <BarChart3 className="h-3.5 w-3.5" aria-hidden="true" />
                                Overview
                              </TabsTrigger>
                            </TabsHighlightItem>
                            <TabsHighlightItem value="findings">
                              <TabsTrigger
                                value="findings"
                                className="relative z-10 inline-flex cursor-pointer items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium text-[#52525C] transition-colors data-[state=active]:bg-[#09090B] data-[state=active]:text-white"
                              >
                                <ListFilter className="h-3.5 w-3.5" aria-hidden="true" />
                                Findings
                                <span className="rounded-full bg-black/10 px-1.5 py-0.5 font-mono text-[10px] tabular-nums [[data-state=active]_&]:bg-white/20 [[data-state=active]_&]:text-white">
                                  {displayedScan.findings_count}
                                </span>
                              </TabsTrigger>
                            </TabsHighlightItem>
                            <TabsHighlightItem value="timeline">
                              <TabsTrigger
                                value="timeline"
                                className="relative z-10 inline-flex cursor-pointer items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-medium text-[#52525C] transition-colors data-[state=active]:bg-[#09090B] data-[state=active]:text-white"
                              >
                                <BookOpen className="h-3.5 w-3.5" aria-hidden="true" />
                                Timeline &amp; Rules
                                <span className="rounded-full bg-black/10 px-1.5 py-0.5 font-mono text-[10px] tabular-nums [[data-state=active]_&]:bg-white/20 [[data-state=active]_&]:text-white">
                                  {rulesCount}
                                </span>
                              </TabsTrigger>
                            </TabsHighlightItem>
                          </TabsList>
                        </TabsHighlight>
                      </div>
                    </Tabs>

                    <div className="flex flex-wrap items-center gap-2 text-[11px] text-[#71717B]">
                      <span className="inline-flex items-center gap-1 rounded-full border border-[#E4E4E7] bg-[#FAFAFA] px-2.5 py-1 font-mono tabular-nums text-[#27272A]">
                        <GitCommitHorizontal className="h-3 w-3 text-[#2559ED]" aria-hidden="true" />
                        {displayedScan.commits_scanned} commits
                      </span>
                      <span className="inline-flex items-center gap-1 rounded-full border border-[#E4E4E7] bg-[#FAFAFA] px-2.5 py-1 font-mono tabular-nums text-[#27272A]">
                        {displayedScan.files_scanned} files
                      </span>
                      {selectedProvider && (
                        <button
                          type="button"
                          onClick={() => setSelectedProvider(null)}
                          className="inline-flex cursor-pointer items-center gap-1 rounded-full border border-[#BFDBFE] bg-[#EFF6FF] px-2.5 py-1 font-medium text-[#2559ED] transition-colors hover:bg-[#DBEAFE]"
                        >
                          {selectedProvider}
                          <X className="h-3 w-3" aria-hidden="true" />
                        </button>
                      )}
                    </div>
                  </div>
                </div>

                {/* Live Telemetry Banner */}
                {isScanLive && (
                  <div
                    role="status"
                    aria-live="polite"
                    className="rounded-2xl border border-[#BFDBFE] bg-[#EFF6FF] p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="flex items-center gap-2 font-medium text-[#09090B]">
                        <Loader2 className="h-4 w-4 animate-spin text-[#2559ED]" aria-hidden="true" />
                        <span>
                          {liveTelemetry?.message ||
                            `Auditing ${displayedScan.repository_label} (${displayedScan.status.toLowerCase()})...`}
                        </span>
                      </div>
                      <div className="flex items-center gap-3 font-mono text-[11px] tabular-nums text-[#52525C]">
                        <span>
                          {progressCommitsScanned}/{progressTotalCommits || '?'} commits
                        </span>
                        <span>
                          {liveTelemetry?.findings_count ?? displayedScan.findings_count} findings
                        </span>
                      </div>
                    </div>
                    <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-[#DBEAFE]">
                      <div
                        className="h-full rounded-full bg-[#2559ED] transition-[width] duration-200 ease-out"
                        style={{
                          width: `${progressTotalCommits > 0 ? Math.max(8, progressPct) : 35}%`,
                        }}
                      />
                    </div>
                  </div>
                )}

                {/* Failed / Cancelled Status Banner */}
                {displayedScan.status === 'FAILED' && (
                  <div
                    role="alert"
                    className="flex items-start gap-2.5 rounded-2xl border border-[#FECACA] bg-[#FEF2F2] px-4 py-3 text-xs text-[#DC2626]"
                  >
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#DC2626]" aria-hidden="true" />
                    <div>
                      <div className="font-semibold">Scan Failed</div>
                      <div className="mt-0.5">
                        {displayedScan.error_message || 'Unexpected error during repository audit.'}
                      </div>
                    </div>
                  </div>
                )}

                {displayedScan.status === 'CANCELLED' && (
                  <div className="rounded-2xl border border-[#FDE68A] bg-[#FFFBEB] px-4 py-3 text-xs text-[#B45309]">
                    Scan was cancelled before completion. Partial telemetry may be incomplete.
                  </div>
                )}

                {/* View 1: Compact Overview Bento (Opixo Analytics Structure + Main-Site Palette) */}
                {workloadTab === 'overview' && (
                  <div className="space-y-4">
                    <KpiStrip scan={displayedScan} loading={scanLoading && !displayedScan} />

                    <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1.35fr_1fr]">
                      <CommitTimelineChart
                        timeline={displayedScan.timeline ?? []}
                        loading={scanLoading}
                      />
                      <ExposureDonutChart
                        scan={displayedScan}
                        breakdown={displayedScan.provider_breakdown ?? []}
                        onSelectProvider={(provider) => {
                          setSelectedProvider(provider);
                          setQuickFilter('ALL');
                          setWorkloadTab('findings');
                        }}
                        onViewAllFindings={() => {
                          setSelectedProvider(null);
                          setQuickFilter('ALL');
                          setWorkloadTab('findings');
                        }}
                        loading={scanLoading}
                      />
                    </div>

                    {/* Bottom 2-Column Compact Summary Strip */}
                    <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1.25fr_1fr]">
                      {/* Priority Active & Zombie Exposures */}
                      <section className="rounded-2xl border border-[#E4E4E7] bg-white p-5">
                        <div className="mb-3.5 flex items-center justify-between gap-2">
                          <div>
                            <h2 className="text-sm font-semibold text-[#09090B]">
                              Priority Exposures
                            </h2>
                            <p className="text-xs text-[#71717B]">
                              Highest-risk active &amp; zombie credentials — click to inspect
                            </p>
                          </div>
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedProvider(null);
                              setQuickFilter('ALL');
                              setWorkloadTab('findings');
                            }}
                            className="inline-flex cursor-pointer items-center gap-1 text-xs font-medium text-[#2559ED] transition-colors hover:text-[#1D4ED8]"
                          >
                            See All
                            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        </div>

                        {priorityLeaks.length === 0 ? (
                          <div className="flex flex-col items-center justify-center rounded-xl border border-[#BBF7D0] bg-[#F0FDF4] px-4 py-8 text-center">
                            <ShieldCheck className="h-6 w-6 text-[#16A34A]" aria-hidden="true" />
                            <p className="mt-2 text-xs font-semibold text-[#15803D]">
                              Zero secret exposures in this scan
                            </p>
                            <p className="mt-0.5 text-[11px] text-[#166534]">
                              All scanned commits and files are clean.
                            </p>
                          </div>
                        ) : (
                          <div className="space-y-2">
                            {priorityLeaks.map((item) => (
                              <button
                                key={item.id}
                                type="button"
                                onClick={() => setSelectedFinding(item)}
                                className="flex w-full cursor-pointer items-center justify-between gap-3 rounded-xl border border-[#E4E4E7] bg-[#FAFAFA] px-3.5 py-2.5 text-left transition-colors hover:border-[#09090B]/30 hover:bg-white"
                              >
                                <div className="flex min-w-0 items-center gap-3">
                                  <span
                                    className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-xl ${
                                      item.status === 'ACTIVE'
                                        ? 'bg-[#FEF2F2] text-[#DC2626]'
                                        : item.status === 'ZOMBIE'
                                          ? 'bg-[#FFFBEB] text-[#D97706]'
                                          : 'bg-[#EFF6FF] text-[#2559ED]'
                                    }`}
                                  >
                                    {item.status === 'ACTIVE' ? (
                                      <Flame className="h-4 w-4" aria-hidden="true" />
                                    ) : item.status === 'ZOMBIE' ? (
                                      <AlertTriangle className="h-4 w-4" aria-hidden="true" />
                                    ) : (
                                      <FileCode2 className="h-4 w-4" aria-hidden="true" />
                                    )}
                                  </span>
                                  <div className="min-w-0">
                                    <div className="flex flex-wrap items-center gap-1.5">
                                      <span className="truncate text-xs font-semibold text-[#09090B]">
                                        {item.rule_name}
                                      </span>
                                      <LifecycleBadge status={item.status} />
                                    </div>
                                    <div className="mt-0.5 truncate font-mono text-[11px] text-[#71717B]">
                                      {item.file_path}:{item.line_number}
                                    </div>
                                  </div>
                                </div>

                                <div className="flex shrink-0 items-center gap-2">
                                  <span className="hidden rounded-lg bg-[#09090B] px-2 py-0.5 font-mono text-[11px] text-[#E4E4E7] sm:inline-block">
                                    {item.masked_secret}
                                  </span>
                                  <ChevronRight
                                    className="h-4 w-4 text-[#A1A1AA]"
                                    aria-hidden="true"
                                  />
                                </div>
                              </button>
                            ))}
                          </div>
                        )}
                      </section>

                      {/* Provider Blast Radius Top Cards */}
                      <section className="rounded-2xl border border-[#E4E4E7] bg-white p-5">
                        <div className="mb-3.5 flex items-center justify-between gap-2">
                          <div>
                            <h2 className="text-sm font-semibold text-[#09090B]">
                              Provider Blast Radius
                            </h2>
                            <p className="text-xs text-[#71717B]">
                              Top exposed providers — select to drill down
                            </p>
                          </div>
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedProvider(null);
                              setQuickFilter('ALL');
                              setWorkloadTab('findings');
                            }}
                            className="inline-flex cursor-pointer items-center gap-1 text-xs font-medium text-[#2559ED] transition-colors hover:text-[#1D4ED8]"
                          >
                            Explore All
                            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        </div>

                        {sortedProviders.length === 0 ? (
                          <div className="rounded-xl border border-dashed border-[#E4E4E7] bg-[#FAFAFA] px-4 py-8 text-center text-xs text-[#71717B]">
                            No provider exposure groups recorded for this scan.
                          </div>
                        ) : (
                          <div className="space-y-2">
                            {sortedProviders.slice(0, 4).map((item) => {
                              const total = Math.max(1, item.count);
                              const activePct = (item.active / total) * 100;
                              const zombiePct = (item.zombie / total) * 100;
                              const wtPct = (item.working_tree / total) * 100;
                              return (
                                <button
                                  key={item.provider}
                                  type="button"
                                  onClick={() => {
                                    setSelectedProvider(item.provider);
                                    setQuickFilter('ALL');
                                    setWorkloadTab('findings');
                                  }}
                                  className="w-full cursor-pointer rounded-xl border border-[#E4E4E7] bg-[#FAFAFA] px-3.5 py-2.5 text-left transition-colors hover:border-[#2559ED]/40 hover:bg-white"
                                >
                                  <div className="flex items-center justify-between gap-2">
                                    <div className="flex min-w-0 items-center gap-2">
                                      <span className="truncate text-xs font-semibold text-[#09090B]">
                                        {item.provider}
                                      </span>
                                      <SeverityBadge severity={item.highest_severity} />
                                    </div>
                                    <span className="font-mono text-xs font-bold tabular-nums text-[#09090B]">
                                      {item.count}
                                    </span>
                                  </div>
                                  <div className="mt-1.5 flex items-center justify-between text-[11px] text-[#71717B]">
                                    <span>{item.category}</span>
                                    <span className="font-mono tabular-nums">
                                      {item.active}A / {item.zombie}Z
                                    </span>
                                  </div>
                                  <div className="mt-2 flex h-1.5 w-full overflow-hidden rounded-full bg-[#E4E4E7]">
                                    {item.active > 0 && (
                                      <div
                                        className="h-full bg-[#DC2626]"
                                        style={{ width: `${activePct}%` }}
                                      />
                                    )}
                                    {item.zombie > 0 && (
                                      <div
                                        className="h-full bg-[#F59E0B]"
                                        style={{ width: `${zombiePct}%` }}
                                      />
                                    )}
                                    {item.working_tree > 0 && (
                                      <div
                                        className="h-full bg-[#2559ED]"
                                        style={{ width: `${wtPct}%` }}
                                      />
                                    )}
                                  </div>
                                </button>
                              );
                            })}
                          </div>
                        )}
                      </section>
                    </div>
                  </div>
                )}

                {/* View 2: Focused Findings Inventory + Removable Filter Chips */}
                {workloadTab === 'findings' && (
                  <div className="min-w-0 max-w-full space-y-3">
                    {hasActiveFilters && (
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-[#E4E4E7] bg-white px-4 py-2.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-[11px] font-medium text-[#71717B]">
                            Active filters:
                          </span>
                          {quickFilter !== 'ALL' && (
                            <button
                              type="button"
                              onClick={() => setQuickFilter('ALL')}
                              className="inline-flex cursor-pointer items-center gap-1 rounded-full bg-[#09090B] px-2.5 py-0.5 text-[11px] font-medium text-white"
                            >
                              Status: {quickFilter}
                              <X className="h-3 w-3" aria-hidden="true" />
                            </button>
                          )}
                          {selectedProvider && (
                            <button
                              type="button"
                              onClick={() => setSelectedProvider(null)}
                              className="inline-flex cursor-pointer items-center gap-1 rounded-full border border-[#BFDBFE] bg-[#EFF6FF] px-2.5 py-0.5 text-[11px] font-medium text-[#2559ED]"
                            >
                              Provider: {selectedProvider}
                              <X className="h-3 w-3" aria-hidden="true" />
                            </button>
                          )}
                          {searchQuery.trim() && (
                            <button
                              type="button"
                              onClick={() => setSearchQuery('')}
                              className="inline-flex cursor-pointer items-center gap-1 rounded-full border border-[#E4E4E7] bg-[#F4F4F5] px-2.5 py-0.5 text-[11px] font-medium text-[#27272A]"
                            >
                              Query: &ldquo;{searchQuery.trim()}&rdquo;
                              <X className="h-3 w-3" aria-hidden="true" />
                            </button>
                          )}
                        </div>
                        <button
                          type="button"
                          onClick={() => {
                            setQuickFilter('ALL');
                            setSelectedProvider(null);
                            setSearchQuery('');
                          }}
                          className="cursor-pointer text-xs font-medium text-[#2559ED] hover:underline"
                        >
                          Clear all
                        </button>
                      </div>
                    )}

                    <FindingsTable
                      findings={findings}
                      totalCount={findingsTotal}
                      loading={findingsLoading || isScanLive}
                      quickFilter={quickFilter}
                      onQuickFilterChange={setQuickFilter}
                      searchQuery={searchQuery}
                      onSearchQueryChange={setSearchQuery}
                      selectedFindingId={selectedFinding?.id ?? null}
                      onSelectFinding={(f) => setSelectedFinding(f)}
                    />
                  </div>
                )}

                {/* View 3: Commit Chronology & Detection Rules Catalog */}
                {workloadTab === 'timeline' && (
                  <div className="space-y-4">
                    <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1.35fr_1fr]">
                      <CommitTimelineChart
                        timeline={displayedScan.timeline ?? []}
                        loading={scanLoading}
                      />

                      <section className="flex flex-col rounded-2xl border border-[#E4E4E7] bg-white p-5">
                        <div className="mb-3 flex items-center justify-between gap-2">
                          <div>
                            <h2 className="text-sm font-semibold text-[#09090B]">
                              Commit Chronology
                            </h2>
                            <p className="text-xs text-[#71717B]">
                              Audited revisions and secret attribution ({recentCommits.length})
                            </p>
                          </div>
                        </div>

                        {recentCommits.length === 0 ? (
                          <div className="flex flex-1 items-center justify-center rounded-xl border border-dashed border-[#E4E4E7] bg-[#FAFAFA] px-4 py-8 text-xs text-[#71717B]">
                            No git commit entries recorded for this target.
                          </div>
                        ) : (
                          <div className="max-h-[260px] space-y-2 overflow-y-auto pr-1">
                            {recentCommits.map((entry) => (
                              <div
                                key={entry.commit_sha}
                                className="rounded-xl border border-[#E4E4E7] bg-[#FAFAFA] px-3.5 py-2.5"
                              >
                                <div className="flex items-center justify-between gap-2">
                                  <div className="flex min-w-0 items-center gap-2">
                                    <span className="rounded-md bg-[#09090B] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-white">
                                      {entry.short_sha}
                                    </span>
                                    <span className="truncate text-xs font-medium text-[#09090B]">
                                      {entry.message || '(no commit message)'}
                                    </span>
                                  </div>
                                  <div className="flex shrink-0 items-center gap-1 font-mono text-[10px] font-semibold tabular-nums">
                                    {entry.introduced > 0 && (
                                      <span className="rounded-full bg-[#FEF2F2] px-2 py-0.5 text-[#DC2626]">
                                        +{entry.introduced}
                                      </span>
                                    )}
                                    {entry.removed > 0 && (
                                      <span className="rounded-full bg-[#FFFBEB] px-2 py-0.5 text-[#D97706]">
                                        -{entry.removed}
                                      </span>
                                    )}
                                  </div>
                                </div>
                                <div className="mt-1 flex items-center justify-between text-[11px] text-[#71717B]">
                                  <span className="truncate">{entry.author}</span>
                                  <span className="shrink-0 font-mono text-[10px]">
                                    {formatShortTimestamp(entry.timestamp)}
                                  </span>
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </section>
                    </div>

                    <RulesCatalogPanel rules={rules} loading={initialLoading} />
                  </div>
                )}
              </>
            )}
          </main>
        </div>
      </div>

      {/* Modals & Inspector Drawer */}
      <ScanLauncherDialog
        open={launcherOpen}
        onOpenChange={setLauncherOpen}
        onLaunchScan={handleLaunchScan}
      />

      <HookGeneratorDialog
        open={hookDialogOpen}
        onOpenChange={setHookDialogOpen}
      />

      <FindingDrawer
        finding={selectedFinding}
        onClose={() => setSelectedFinding(null)}
        onUpdateTriage={handleUpdateTriage}
        updatingId={updatingFindingId}
      />
    </div>
  );
}

export default App;
