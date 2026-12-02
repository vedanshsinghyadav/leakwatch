import { Button } from '@animate-ui/react/primitives/buttons/button';
import { scale } from '@animate-ui/react/utils/motion';
import {
  ArrowLeft,
  ChevronLeft,
  ChevronRight,
  FolderGit2,
  GitBranch,
  Loader2,
  Play,
  Plus,
  Shield,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import type { ScanResponse } from '../types/leakwatch';
import { formatRelativeTime } from '../utils/format';

interface ScanHistoryRailProps {
  scans: ScanResponse[];
  activeScanId: string | null;
  collapsed: boolean;
  onToggleCollapse: () => void;
  onSelectScan: (scanId: string) => void;
  onDeleteScan: (scanId: string) => void;
  deletingScanId: string | null;
  onBackToLanding: () => void;
  onOpenNewScan: () => void;
  onOpenHookDialog: () => void;
}

function TargetIcon({ sourceType }: { sourceType: string }) {
  if (sourceType === 'github_repo') {
    return <GitBranch className="h-3.5 w-3.5 shrink-0 text-[#2559ED]" aria-hidden="true" />;
  }
  if (sourceType === 'demo') {
    return <Play className="h-3.5 w-3.5 shrink-0 text-[#16A34A]" aria-hidden="true" />;
  }
  return <FolderGit2 className="h-3.5 w-3.5 shrink-0 text-[#52525C]" aria-hidden="true" />;
}

export function ScanHistoryRail({
  scans,
  activeScanId,
  collapsed,
  onToggleCollapse,
  onSelectScan,
  onDeleteScan,
  deletingScanId,
  onBackToLanding,
  onOpenNewScan,
  onOpenHookDialog,
}: ScanHistoryRailProps) {
  if (collapsed) {
    return (
      <aside
        aria-label="Scan history"
        className="hidden shrink-0 flex-col items-center rounded-l-[24px] border-r border-[#E4E4E7] bg-white py-4 text-[#09090B] lg:flex lg:w-14"
      >
        <button
          type="button"
          onClick={onBackToLanding}
          aria-label="Back to overview"
          className="flex h-8 w-8 cursor-pointer items-center justify-center rounded-xl bg-[#2559ED] text-white shadow-xs"
        >
          <Shield className="h-4 w-4" aria-hidden="true" />
        </button>

        <button
          type="button"
          onClick={onToggleCollapse}
          aria-label="Expand scan history rail"
          className="mt-4 flex h-8 w-8 cursor-pointer items-center justify-center rounded-lg border border-[#E4E4E7] bg-[#FAFAFA] text-[#52525C] transition-colors hover:border-[#2559ED]/50 hover:text-[#2559ED]"
        >
          <ChevronRight className="h-4 w-4" aria-hidden="true" />
        </button>

        <span className="mt-5 font-mono text-[10px] tracking-wider text-[#71717B] [writing-mode:vertical-rl]">
          HISTORY ({scans.length})
        </span>
      </aside>
    );
  }

  return (
    <aside
      aria-label="Scan history"
      className="flex w-full shrink-0 flex-col justify-between rounded-t-[24px] border-b border-[#E4E4E7] bg-white text-[#09090B] lg:w-[272px] lg:rounded-l-[24px] lg:rounded-tr-none lg:border-b-0 lg:border-r"
    >
      <div>
        {/* Brand + Overview Link */}
        <div className="flex items-center justify-between border-b border-[#E4E4E7] px-4 py-4">
          <button
            type="button"
            onClick={onBackToLanding}
            className="group inline-flex cursor-pointer items-center gap-2.5 text-left"
          >
            <span className="flex h-8 w-8 items-center justify-center rounded-xl bg-[#2559ED] text-white shadow-xs">
              <Shield className="h-4 w-4" aria-hidden="true" />
            </span>
            <div>
              <div className="text-sm font-bold tracking-tight text-[#09090B]">LeakWatch</div>
              <div className="inline-flex items-center gap-1 text-[11px] text-[#71717B] group-hover:text-[#09090B]">
                <ArrowLeft className="h-3 w-3" aria-hidden="true" />
                Overview
              </div>
            </div>
          </button>

          <button
            type="button"
            onClick={onToggleCollapse}
            aria-label="Collapse scan history rail"
            className="hidden h-7 w-7 cursor-pointer items-center justify-center rounded-lg text-[#71717B] transition-colors hover:bg-[#F4F4F5] hover:text-[#09090B] lg:inline-flex"
          >
            <ChevronLeft className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Primary Sidebar Actions */}
        <div className="space-y-2 border-b border-[#E4E4E7] px-4 py-3.5">
          <Button
            type="button"
            tapScale={scale.press}
            onClick={onOpenNewScan}
            className="flex w-full cursor-pointer items-center justify-center gap-2 rounded-full bg-[#2559ED] px-4 py-2 text-xs font-semibold text-white shadow-xs transition-colors hover:bg-[#1D4ED8]"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            New Scan
          </Button>

          <Button
            type="button"
            tapScale={scale.press}
            onClick={onOpenHookDialog}
            className="flex w-full cursor-pointer items-center justify-center gap-2 rounded-full border border-[#E4E4E7] bg-[#FAFAFA] px-4 py-2 text-xs font-medium text-[#27272A] transition-colors hover:border-[#09090B]/30 hover:bg-white hover:text-[#09090B]"
          >
            <ShieldCheck className="h-3.5 w-3.5 text-[#16A34A]" aria-hidden="true" />
            Pre-Commit Hook
          </Button>
        </div>

        {/* Audit History List */}
        <div className="flex items-center justify-between px-4 pt-3.5 pb-1.5">
          <h2 className="text-[11px] font-semibold uppercase tracking-wider text-[#71717B]">
            Audit History
          </h2>
          <span className="rounded-full bg-[#F4F4F5] px-2 py-0.5 font-mono text-[10px] tabular-nums text-[#52525C]">
            {scans.length}
          </span>
        </div>

        <div className="max-h-52 overflow-y-auto px-3 pb-3 lg:max-h-[calc(100vh-19rem)]">
          {scans.length === 0 ? (
            <p className="px-2 py-4 text-xs text-[#71717B]">
              No scans yet. Launch a local, GitHub, or demo audit above.
            </p>
          ) : (
            <ul className="space-y-1.5">
              {scans.map((item) => {
                const isSelected = item.id === activeScanId;
                const isRunning = item.status === 'PENDING' || item.status === 'RUNNING';
                const isDeleting = deletingScanId === item.id;

                return (
                  <li
                    key={item.id}
                    className={`group relative rounded-xl border transition-colors ${
                      isSelected
                        ? 'border-[#BFDBFE] bg-[#EFF6FF]'
                        : 'border-transparent bg-transparent hover:border-[#E4E4E7] hover:bg-[#FAFAFA]'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => onSelectScan(item.id)}
                      className="w-full cursor-pointer rounded-xl px-3 py-2.5 pr-9 text-left"
                    >
                      <div className="flex items-center gap-2">
                        <TargetIcon sourceType={item.source_type} />
                        <span className="truncate text-xs font-semibold text-[#09090B]">
                          {item.repository_label}
                        </span>
                      </div>

                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[11px] text-[#71717B]">
                        <span className="font-mono tabular-nums text-[#52525C]">
                          {item.commits_scanned}c
                        </span>
                        <span aria-hidden="true">·</span>
                        <span>{formatRelativeTime(item.created_at)}</span>

                        {isRunning && (
                          <span className="inline-flex items-center gap-1 rounded-full bg-[#DBEAFE] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#2559ED]">
                            <Loader2 className="h-2.5 w-2.5 animate-spin" aria-hidden="true" />
                            LIVE
                          </span>
                        )}
                        {item.status === 'FAILED' && (
                          <span className="rounded-full bg-[#FEF2F2] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#DC2626]">
                            FAILED
                          </span>
                        )}
                        {item.status === 'CANCELLED' && (
                          <span className="rounded-full bg-[#F4F4F5] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#71717B]">
                            CANCELLED
                          </span>
                        )}
                      </div>

                      {item.status === 'COMPLETED' && (item.active_count > 0 || item.zombie_count > 0) && (
                        <div className="mt-2 flex items-center gap-1.5">
                          {item.active_count > 0 && (
                            <span className="rounded-full border border-[#FECACA] bg-[#FEF2F2] px-2 py-0.5 font-mono text-[10px] font-medium tabular-nums text-[#DC2626]">
                              {item.active_count} active
                            </span>
                          )}
                          {item.zombie_count > 0 && (
                            <span className="rounded-full border border-[#FDE68A] bg-[#FFFBEB] px-2 py-0.5 font-mono text-[10px] font-medium tabular-nums text-[#B45309]">
                              {item.zombie_count} zombie
                            </span>
                          )}
                        </div>
                      )}
                    </button>

                    <Button
                      type="button"
                      tapScale={scale.press}
                      disabled={isDeleting}
                      onClick={(e) => {
                        e.stopPropagation();
                        onDeleteScan(item.id);
                      }}
                      aria-label={`Delete scan ${item.repository_label}`}
                      className="absolute right-2 top-2 inline-flex h-6 w-6 cursor-pointer items-center justify-center rounded-lg text-[#A1A1AB] opacity-70 transition-colors hover:bg-[#FEF2F2] hover:text-[#DC2626] group-hover:opacity-100 disabled:opacity-40"
                    >
                      {isDeleting ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                      ) : (
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      )}
                    </Button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </div>

      {/* Bottom Passive Notice */}
      <div className="hidden border-t border-[#E4E4E7] p-4 lg:block">
        <div className="rounded-2xl border border-[#BFDBFE]/80 bg-[#EFF6FF]/65 p-3">
          <div className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#2559ED]">
            Zero Plaintext
          </div>
          <p className="mt-1 text-[11px] leading-relaxed text-[#52525C]">
            All findings are masked in memory before storage.
          </p>
        </div>
      </div>
    </aside>
  );
}
