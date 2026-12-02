import { Root as Tooltip, TooltipContent, TooltipPortal, TooltipProvider, TooltipTrigger } from '@animate-ui/react/primitives/radix-ui/tooltip';
import { Layers } from 'lucide-react';
import type { ProviderBreakdownEntry } from '../types/leakwatch';
import { SeverityBadge } from './Badges';

interface ProviderBreakdownProps {
  breakdown: ProviderBreakdownEntry[];
  selectedProvider: string | null;
  onSelectProvider: (provider: string | null) => void;
  loading?: boolean;
}

export function ProviderBreakdown({
  breakdown,
  selectedProvider,
  onSelectProvider,
  loading = false,
}: ProviderBreakdownProps) {
  if (loading) {
    return (
      <div className="h-64 animate-pulse rounded-2xl border border-[#E4E4E7] bg-white p-5">
        <div className="h-4 w-48 rounded bg-[#F4F4F5]" />
        <div className="mt-5 space-y-3">
          {Array.from({ length: 4 }).map((_, i) => (
            <div key={i} className="h-8 rounded-xl bg-[#F4F4F5]" />
          ))}
        </div>
      </div>
    );
  }

  const maxCount = breakdown.reduce((acc, item) => Math.max(acc, item.count), 1);

  return (
    <section
      aria-label="Provider blast radius breakdown"
      className="flex flex-col justify-between rounded-2xl border border-[#E4E4E7] bg-white p-5"
    >
      <div className="flex items-center justify-between gap-2">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-semibold text-[#09090B]">
            <Layers className="h-4 w-4 text-[#2559ED]" aria-hidden="true" />
            Provider &amp; Blast Radius
          </h2>
          <p className="mt-0.5 text-xs text-[#71717B]">
            Click a provider bar to filter findings below
          </p>
        </div>

        {selectedProvider && (
          <button
            type="button"
            onClick={() => onSelectProvider(null)}
            className="cursor-pointer rounded-full border border-[#BFDBFE] bg-[#EFF6FF] px-3 py-1 text-[11px] font-medium text-[#2559ED] transition-colors hover:bg-[#DBEAFE]"
          >
            Clear: {selectedProvider}
          </button>
        )}
      </div>

      {breakdown.length === 0 ? (
        <div className="mt-3 flex h-40 items-center justify-center rounded-xl border border-dashed border-[#E4E4E7] bg-[#FAFAFA] text-xs text-[#71717B]">
          No provider exposures detected in this audit.
        </div>
      ) : (
        <TooltipProvider delayDuration={180}>
          <ul className="mt-3 space-y-2">
            {breakdown.slice(0, 7).map((entry) => {
              const totalPct = Math.max(6, Math.round((entry.count / maxCount) * 100));
              const activePct = entry.count > 0 ? Math.round((entry.active / entry.count) * 100) : 0;
              const zombiePct = entry.count > 0 ? Math.round((entry.zombie / entry.count) * 100) : 0;
              const wtPct = Math.max(0, 100 - activePct - zombiePct);
              const isSelected = selectedProvider === entry.provider;

              return (
                <li key={entry.provider}>
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <button
                        type="button"
                        onClick={() =>
                          onSelectProvider(isSelected ? null : entry.provider)
                        }
                        className={`w-full cursor-pointer rounded-xl border px-3.5 py-2 text-left transition-colors ${
                          isSelected
                            ? 'border-[#2559ED] bg-[#EFF6FF]/60'
                            : 'border-[#E4E4E7] bg-[#FAFAFA] hover:border-[#09090B]/30 hover:bg-white'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <div className="flex min-w-0 items-center gap-2">
                            <span className="truncate font-semibold text-[#09090B]">
                              {entry.provider}
                            </span>
                            <span className="hidden truncate text-[11px] text-[#71717B] sm:inline">
                              {entry.category}
                            </span>
                          </div>
                          <div className="flex shrink-0 items-center gap-2">
                            <SeverityBadge severity={entry.highest_severity} />
                            <span className="font-mono text-xs font-bold tabular-nums text-[#09090B]">
                              {entry.count}
                            </span>
                          </div>
                        </div>

                        <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[#E4E4E7]">
                          <div
                            className="flex h-full overflow-hidden rounded-full"
                            style={{ width: `${totalPct}%` }}
                          >
                            {entry.active > 0 && (
                              <span
                                className="h-full bg-[#DC2626]"
                                style={{ width: `${activePct}%` }}
                              />
                            )}
                            {entry.zombie > 0 && (
                              <span
                                className="h-full bg-[#F59E0B]"
                                style={{ width: `${zombiePct}%` }}
                              />
                            )}
                            {entry.working_tree > 0 && (
                              <span
                                className="h-full bg-[#2559ED]"
                                style={{ width: `${wtPct}%` }}
                              />
                            )}
                          </div>
                        </div>
                      </button>
                    </TooltipTrigger>
                    <TooltipPortal>
                      <TooltipContent
                        sideOffset={6}
                        className="z-50 rounded-xl border border-[#27272A] bg-[#09090B] px-3 py-2 text-xs text-white shadow-xl"
                      >
                        <div className="font-semibold">{entry.provider}</div>
                        <div className="mt-1 flex items-center gap-3 font-mono text-[11px] tabular-nums">
                          <span className="text-[#FCA5A5]">{entry.active} active</span>
                          <span className="text-[#FCD34D]">{entry.zombie} zombie</span>
                          {entry.working_tree > 0 && (
                            <span className="text-[#93C5FD]">{entry.working_tree} working</span>
                          )}
                        </div>
                      </TooltipContent>
                    </TooltipPortal>
                  </Tooltip>
                </li>
              );
            })}
          </ul>
          {breakdown.length > 7 && (
            <p className="mt-2 text-right font-mono text-[11px] text-[#71717B]">
              +{breakdown.length - 7} more providers in findings below
            </p>
          )}
        </TooltipProvider>
      )}
    </section>
  );
}
