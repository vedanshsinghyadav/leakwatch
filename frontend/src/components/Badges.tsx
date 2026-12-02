import { AlertTriangle, CheckCircle2, EyeOff, FileCode2, Flame, ShieldAlert } from 'lucide-react';
import type { FindingStatus, TriageState } from '../types/leakwatch';

export function LifecycleBadge({ status }: { status: FindingStatus }) {
  if (status === 'ACTIVE') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-[#FECACA] bg-[#FEF2F2] px-2.5 py-0.5 text-[11px] font-semibold tracking-wide text-[#DC2626]">
        <Flame className="h-3 w-3 text-[#DC2626]" aria-hidden="true" />
        ACTIVE
      </span>
    );
  }
  if (status === 'ZOMBIE') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-[#FDE68A] bg-[#FFFBEB] px-2.5 py-0.5 text-[11px] font-semibold tracking-wide text-[#B45309]">
        <AlertTriangle className="h-3 w-3 text-[#D97706]" aria-hidden="true" />
        ZOMBIE
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-[#BFDBFE] bg-[#EFF6FF] px-2.5 py-0.5 text-[11px] font-semibold tracking-wide text-[#2559ED]">
      <FileCode2 className="h-3 w-3 text-[#2559ED]" aria-hidden="true" />
      WORKING TREE
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const norm = severity.toUpperCase();
  let classes = 'border-[#E4E4E7] bg-[#F4F4F5] text-[#52525C]';
  if (norm === 'CRITICAL') {
    classes = 'border-[#FECACA] bg-[#FEF2F2] text-[#DC2626]';
  } else if (norm === 'HIGH') {
    classes = 'border-[#FDE68A] bg-[#FFFBEB] text-[#B45309]';
  } else if (norm === 'MEDIUM') {
    classes = 'border-[#BFDBFE] bg-[#EFF6FF] text-[#2559ED]';
  }

  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider ${classes}`}
    >
      {norm === 'CRITICAL' && (
        <ShieldAlert className="h-2.5 w-2.5 text-[#DC2626]" aria-hidden="true" />
      )}
      {norm}
    </span>
  );
}

export function ConfidenceBadge({ confidence }: { confidence: string }) {
  const norm = confidence.toUpperCase();
  const classes =
    norm === 'HIGH'
      ? 'border-[#BBF7D0] bg-[#F0FDF4] text-[#15803D]'
      : norm === 'MEDIUM'
        ? 'border-[#BFDBFE] bg-[#EFF6FF] text-[#2559ED]'
        : 'border-[#E4E4E7] bg-[#F4F4F5] text-[#71717B]';

  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 font-mono text-[10px] font-medium uppercase tracking-wider ${classes}`}
    >
      {norm}
    </span>
  );
}

export function TriageBadge({ state }: { state: TriageState }) {
  if (state === 'RESOLVED') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-[#BBF7D0] bg-[#F0FDF4] px-2.5 py-0.5 text-[11px] font-medium text-[#15803D]">
        <CheckCircle2 className="h-3 w-3 text-[#16A34A]" aria-hidden="true" />
        Resolved
      </span>
    );
  }
  if (state === 'FALSE_POSITIVE') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-[#E4E4E7] bg-[#F4F4F5] px-2.5 py-0.5 text-[11px] font-medium text-[#71717B]">
        <EyeOff className="h-3 w-3 text-[#71717B]" aria-hidden="true" />
        Suppressed
      </span>
    );
  }
  if (state === 'ACKNOWLEDGED') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-[#BFDBFE] bg-[#EFF6FF] px-2.5 py-0.5 text-[11px] font-medium text-[#2559ED]">
        Acknowledged
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded-full border border-[#E4E4E7] bg-white px-2.5 py-0.5 text-[11px] font-medium text-[#27272A]">
      Open
    </span>
  );
}
