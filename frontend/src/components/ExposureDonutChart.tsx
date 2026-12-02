import { useMemo, useState } from 'react';
import { ArrowRight, PieChart } from 'lucide-react';
import type { ProviderBreakdownEntry, ScanResponse } from '../types/leakwatch';

interface ExposureDonutChartProps {
  scan: ScanResponse | null;
  breakdown: ProviderBreakdownEntry[];
  onSelectProvider: (provider: string) => void;
  onViewAllFindings: () => void;
  loading?: boolean;
}

const PALETTE = ['#2559ED', '#4CC6EB', '#C7B5F8', '#06093A', '#DC2626', '#F59E0B'];

export function ExposureDonutChart({
  scan,
  breakdown,
  onSelectProvider,
  onViewAllFindings,
  loading = false,
}: ExposureDonutChartProps) {
  const [mode, setMode] = useState<'lifecycle' | 'provider'>('lifecycle');
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  const segments = useMemo(() => {
    if (mode === 'lifecycle') {
      const active = scan?.active_count ?? 0;
      const zombie = scan?.zombie_count ?? 0;
      const working = scan?.working_tree_count ?? 0;
      return [
        { label: 'Active in HEAD', value: active, color: '#DC2626', providerKey: null },
        { label: 'Zombie History', value: zombie, color: '#F59E0B', providerKey: null },
        { label: 'Working Tree', value: working, color: '#2559ED', providerKey: null },
      ].filter((s) => s.value > 0);
    }

    return breakdown.slice(0, 6).map((item, idx) => ({
      label: item.provider,
      value: item.count,
      color: PALETTE[idx % PALETTE.length] ?? '#2559ED',
      providerKey: item.provider,
    }));
  }, [mode, scan, breakdown]);

  const total = useMemo(
    () => segments.reduce((acc, s) => acc + s.value, 0),
    [segments],
  );

  if (loading) {
    return (
      <div className="h-72 animate-pulse rounded-2xl border border-[#E4E4E7] bg-white p-5">
        <div className="h-4 w-40 rounded bg-[#F4F4F5]" />
        <div className="mt-6 flex items-center gap-6">
          <div className="h-36 w-36 rounded-full bg-[#F4F4F5]" />
          <div className="flex-1 space-y-2.5">
            <div className="h-4 rounded bg-[#F4F4F5]" />
            <div className="h-4 rounded bg-[#F4F4F5]" />
            <div className="h-4 rounded bg-[#F4F4F5]" />
          </div>
        </div>
      </div>
    );
  }

  const radius = 58;
  const strokeWidth = 22;
  const circumference = 2 * Math.PI * radius;
  const gapPx = segments.length > 1 ? 5 : 0;

  let offsetAccumulator = 0;
  const arcs = segments.map((seg, idx) => {
    const share = total > 0 ? seg.value / total : 0;
    const rawLen = share * circumference;
    const dashLen = Math.max(4, rawLen - gapPx);
    const dashOffset = -offsetAccumulator;
    offsetAccumulator += rawLen;
    return { ...seg, idx, dashLen, dashOffset, pct: Math.round(share * 100) };
  });

  const hovered = hoveredIdx !== null ? arcs[hoveredIdx] ?? null : null;

  return (
    <section
      aria-label="Exposure breakdown donut chart"
      className="flex flex-col justify-between rounded-2xl border border-[#E4E4E7] bg-white p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-semibold text-[#09090B]">
            <PieChart className="h-4 w-4 text-[#2559ED]" aria-hidden="true" />
            Exposure Breakdown
          </h2>
          <p className="mt-0.5 text-xs text-[#71717B]">
            Distribution across lifecycle state &amp; providers
          </p>
        </div>

        <div className="inline-flex rounded-full border border-[#E4E4E7] bg-[#FAFAFA] p-0.5 text-[11px]">
          <button
            type="button"
            onClick={() => {
              setHoveredIdx(null);
              setMode('lifecycle');
            }}
            className={`cursor-pointer rounded-full px-2.5 py-1 font-medium transition-colors ${
              mode === 'lifecycle'
                ? 'bg-[#09090B] text-white'
                : 'text-[#52525C] hover:text-[#09090B]'
            }`}
          >
            Lifecycle
          </button>
          <button
            type="button"
            onClick={() => {
              setHoveredIdx(null);
              setMode('provider');
            }}
            className={`cursor-pointer rounded-full px-2.5 py-1 font-medium transition-colors ${
              mode === 'provider'
                ? 'bg-[#09090B] text-white'
                : 'text-[#52525C] hover:text-[#09090B]'
            }`}
          >
            Provider
          </button>
        </div>
      </div>

      {total === 0 ? (
        <div className="my-6 flex h-36 items-center justify-center rounded-xl border border-dashed border-[#E4E4E7] bg-[#FAFAFA] text-xs text-[#71717B]">
          No secret exposures detected in this audit.
        </div>
      ) : (
        <div className="my-4 grid grid-cols-1 items-center gap-5 sm:grid-cols-[164px_1fr]">
          {/* Donut Ring */}
          <div className="relative mx-auto flex h-40 w-40 items-center justify-center">
            <svg viewBox="0 0 160 160" className="h-40 w-40 -rotate-90" role="img" aria-label="Exposure breakdown ring">
              <circle
                cx="80"
                cy="80"
                r={radius}
                fill="none"
                stroke="#F4F4F5"
                strokeWidth={strokeWidth}
              />
              {arcs.map((arc) => {
                const isActive = hoveredIdx === arc.idx;
                return (
                  <circle
                    key={arc.label}
                    cx="80"
                    cy="80"
                    r={radius}
                    fill="none"
                    stroke={arc.color}
                    strokeWidth={isActive ? strokeWidth + 4 : strokeWidth}
                    strokeDasharray={`${arc.dashLen} ${circumference}`}
                    strokeDashoffset={arc.dashOffset}
                    strokeLinecap="butt"
                    className="cursor-pointer transition-all duration-150"
                    onMouseEnter={() => setHoveredIdx(arc.idx)}
                    onMouseLeave={() => setHoveredIdx(null)}
                    onClick={() => {
                      if (arc.providerKey) onSelectProvider(arc.providerKey);
                      else onViewAllFindings();
                    }}
                  />
                );
              })}
            </svg>
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
              <span className="font-mono text-2xl font-bold tabular-nums text-[#09090B]">
                {hovered ? hovered.value : total}
              </span>
              <span className="max-w-[78px] truncate text-[10px] font-medium text-[#71717B]">
                {hovered ? `${hovered.pct}% share` : 'Total Leaks'}
              </span>
            </div>
          </div>

          {/* Clean Color-Dot Legend */}
          <ul className="space-y-2">
            {arcs.map((arc) => {
              const isActive = hoveredIdx === arc.idx;
              return (
                <li key={arc.label}>
                  <button
                    type="button"
                    onMouseEnter={() => setHoveredIdx(arc.idx)}
                    onMouseLeave={() => setHoveredIdx(null)}
                    onClick={() => {
                      if (arc.providerKey) onSelectProvider(arc.providerKey);
                      else onViewAllFindings();
                    }}
                    className={`flex w-full cursor-pointer items-center justify-between gap-2 rounded-xl px-2.5 py-1.5 text-xs transition-colors ${
                      isActive ? 'bg-[#F4F4F5]' : 'hover:bg-[#FAFAFA]'
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <span
                        className="h-2.5 w-2.5 shrink-0 rounded-full"
                        style={{ backgroundColor: arc.color }}
                        aria-hidden="true"
                      />
                      <span className="truncate font-medium text-[#27272A]">{arc.label}</span>
                    </span>
                    <span className="flex shrink-0 items-center gap-2 font-mono text-[11px] tabular-nums">
                      <span className="font-semibold text-[#09090B]">{arc.value}</span>
                      <span className="text-[#71717B]">{arc.pct}%</span>
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>
      )}

      <div className="flex items-center justify-between border-t border-[#F4F4F5] pt-3 text-xs">
        <span className="text-[#71717B]">
          {scan?.high_confidence_count ?? 0} high-confidence findings
        </span>
        <button
          type="button"
          onClick={onViewAllFindings}
          className="inline-flex cursor-pointer items-center gap-1 font-medium text-[#2559ED] hover:underline"
        >
          See Details <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      </div>
    </section>
  );
}
