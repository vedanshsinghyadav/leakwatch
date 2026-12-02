import { useMemo, useState } from 'react';
import { GitCommitHorizontal } from 'lucide-react';
import type { TimelineEntry } from '../types/leakwatch';
import { formatShortTimestamp } from '../utils/format';

interface CommitTimelineChartProps {
  timeline: TimelineEntry[];
  loading?: boolean;
}

export function CommitTimelineChart({ timeline, loading = false }: CommitTimelineChartProps) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  const visibleEntries = useMemo(() => {
    if (timeline.length <= 14) return timeline;
    return timeline.slice(timeline.length - 14);
  }, [timeline]);

  const maxValue = useMemo(() => {
    let max = 1;
    for (const item of visibleEntries) {
      max = Math.max(max, item.introduced + item.removed);
    }
    return max;
  }, [visibleEntries]);

  const peakIdx = useMemo(() => {
    let bestIdx = -1;
    let bestVal = 0;
    visibleEntries.forEach((item, idx) => {
      const total = item.introduced + item.removed;
      if (total > bestVal) {
        bestVal = total;
        bestIdx = idx;
      }
    });
    return bestIdx;
  }, [visibleEntries]);

  const activeIdx = hoveredIdx !== null ? hoveredIdx : peakIdx >= 0 ? peakIdx : null;
  const activeEntry = activeIdx !== null ? visibleEntries[activeIdx] ?? null : null;

  if (loading) {
    return (
      <div className="h-72 animate-pulse rounded-2xl border border-[#E4E4E7] bg-white p-5">
        <div className="h-4 w-44 rounded bg-[#F4F4F5]" />
        <div className="mt-6 h-44 rounded-xl bg-[#F4F4F5]" />
      </div>
    );
  }

  const svgWidth = 560;
  const svgHeight = 186;
  const padLeft = 28;
  const padRight = 14;
  const padTop = 36;
  const padBottom = 26;
  const plotWidth = svgWidth - padLeft - padRight;
  const plotHeight = svgHeight - padTop - padBottom;

  const count = Math.max(visibleEntries.length, 1);
  const slotWidth = plotWidth / count;
  const barWidth = Math.max(10, Math.min(28, slotWidth * 0.54));

  return (
    <section
      aria-label="Commit leak activity"
      className="flex flex-col justify-between rounded-2xl border border-[#E4E4E7] bg-white p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-semibold text-[#09090B]">
            <GitCommitHorizontal className="h-4 w-4 text-[#2559ED]" aria-hidden="true" />
            Commit Leak Activity
          </h2>
          <p className="mt-0.5 text-xs text-[#71717B]">
            Introduced vs. deleted secrets per audited commit
          </p>
        </div>

        <div className="flex items-center gap-3 text-[11px] font-medium text-[#52525C]">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#2559ED]" aria-hidden="true" />
            Introduced
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#F59E0B]" aria-hidden="true" />
            Removed
          </span>
        </div>
      </div>

      {visibleEntries.length === 0 ? (
        <div className="my-6 flex h-40 items-center justify-center rounded-xl border border-dashed border-[#E4E4E7] bg-[#FAFAFA] text-xs text-[#71717B]">
          No secret addition or removal events recorded in commit history.
        </div>
      ) : (
        <div className="relative mt-2">
          <svg
            viewBox={`0 0 ${svgWidth} ${svgHeight}`}
            className="h-48 w-full overflow-visible"
            role="img"
            aria-label={`Commit activity across ${visibleEntries.length} commits`}
          >
            {[0, 0.5, 1].map((ratio) => {
              const y = padTop + plotHeight * (1 - ratio);
              const val = Math.round(maxValue * ratio);
              return (
                <g key={ratio}>
                  <line
                    x1={padLeft}
                    y1={y}
                    x2={svgWidth - padRight}
                    y2={y}
                    stroke="#F4F4F5"
                    strokeDasharray={ratio === 0 ? undefined : '4 4'}
                  />
                  <text
                    x={4}
                    y={y + 3}
                    fill="#71717B"
                    fontSize="9"
                    className="font-mono"
                  >
                    {val}
                  </text>
                </g>
              );
            })}

            {visibleEntries.map((entry, idx) => {
              const cx = padLeft + idx * slotWidth + slotWidth / 2;
              const bx = cx - barWidth / 2;
              const total = entry.introduced + entry.removed;
              const barH = total > 0 ? Math.max(10, (total / maxValue) * plotHeight) : 6;
              const introH =
                total > 0 ? (entry.introduced / total) * barH : 0;
              const remH =
                total > 0 ? (entry.removed / total) * barH : 0;
              const barTop = padTop + plotHeight - barH;
              const isHighlighted = activeIdx === idx;

              return (
                <g
                  key={entry.commit_sha}
                  tabIndex={0}
                  role="button"
                  aria-label={`Commit ${entry.short_sha}: ${entry.introduced} introduced, ${entry.removed} removed`}
                  onMouseEnter={() => setHoveredIdx(idx)}
                  onMouseLeave={() => setHoveredIdx(null)}
                  onFocus={() => setHoveredIdx(idx)}
                  onBlur={() => setHoveredIdx(null)}
                  className="cursor-pointer outline-none"
                >
                  <rect
                    x={padLeft + idx * slotWidth}
                    y={padTop}
                    width={slotWidth}
                    height={plotHeight}
                    fill="transparent"
                  />

                  {total === 0 ? (
                    <rect
                      x={bx}
                      y={padTop + plotHeight - 6}
                      width={barWidth}
                      height={6}
                      rx={3}
                      fill={isHighlighted ? '#D4D4D8' : '#F4F4F5'}
                    />
                  ) : (
                    <>
                      {/* Base bar rounded */}
                      {entry.removed > 0 && (
                        <rect
                          x={bx}
                          y={barTop + introH}
                          width={barWidth}
                          height={Math.max(4, remH)}
                          rx={4}
                          fill={isHighlighted ? '#D97706' : '#FDE68A'}
                        />
                      )}
                      {entry.introduced > 0 && (
                        <rect
                          x={bx}
                          y={barTop}
                          width={barWidth}
                          height={Math.max(4, introH)}
                          rx={4}
                          fill={isHighlighted ? '#2559ED' : '#BFDBFE'}
                        />
                      )}
                    </>
                  )}

                  {/* Floating pill callout above active/peak bar (Opixo style) */}
                  {isHighlighted && total > 0 && (() => {
                    const pillW = 94;
                    const clampedX = Math.max(
                      padLeft,
                      Math.min(svgWidth - padRight - pillW, cx - pillW / 2),
                    );
                    const pillY = Math.max(2, barTop - 28);
                    return (
                      <g className="pointer-events-none">
                        <rect
                          x={clampedX}
                          y={pillY}
                          width={pillW}
                          height={22}
                          rx={11}
                          fill="#09090B"
                        />
                        <text
                          x={clampedX + pillW / 2}
                          y={pillY + 14}
                          textAnchor="middle"
                          fill="#FFFFFF"
                          fontSize="9"
                          className="font-mono font-semibold"
                        >
                          {`+${entry.introduced} / -${entry.removed} · ${entry.short_sha}`}
                        </text>
                      </g>
                    );
                  })()}

                  {(visibleEntries.length <= 8 || idx % 2 === 0 || isHighlighted) && (
                    <text
                      x={cx}
                      y={svgHeight - 6}
                      textAnchor="middle"
                      fill={isHighlighted ? '#09090B' : '#71717B'}
                      fontSize="9"
                      className="font-mono"
                    >
                      {entry.short_sha}
                    </text>
                  )}
                </g>
              );
            })}
          </svg>

          <div
            role="status"
            aria-live="polite"
            className="mt-1 flex min-h-8 items-center justify-between rounded-xl border border-[#E4E4E7] bg-[#FAFAFA] px-3 py-1.5 text-xs"
          >
            {activeEntry ? (
              <div className="flex w-full flex-wrap items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-2">
                  <span className="rounded-md bg-[#09090B] px-1.5 py-0.5 font-mono text-[11px] text-white">
                    {activeEntry.short_sha}
                  </span>
                  <span className="truncate font-medium text-[#09090B]">
                    {activeEntry.message}
                  </span>
                </div>
                <span className="shrink-0 font-mono text-[11px] text-[#71717B]">
                  {formatShortTimestamp(activeEntry.timestamp)}
                </span>
              </div>
            ) : (
              <span className="text-[#71717B]">
                Hover any commit bar to inspect SHA, delta, and commit message.
              </span>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
