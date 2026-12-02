import { type KeyboardEvent, useRef } from 'react';
import { ChevronRight, Search, ShieldCheck } from 'lucide-react';
import type { FindingResponse } from '../types/leakwatch';
import { shortSha } from '../utils/format';
import { ConfidenceBadge, LifecycleBadge, SeverityBadge, TriageBadge } from './Badges';

export type QuickFilterKey =
  | 'ALL'
  | 'ACTIVE'
  | 'ZOMBIE'
  | 'WORKING_TREE'
  | 'HIGH_CONFIDENCE'
  | 'SUPPRESSED';

interface FindingsTableProps {
  findings: FindingResponse[];
  totalCount: number;
  loading?: boolean;
  quickFilter: QuickFilterKey;
  onQuickFilterChange: (next: QuickFilterKey) => void;
  searchQuery: string;
  onSearchQueryChange: (q: string) => void;
  selectedFindingId: number | null;
  onSelectFinding: (finding: FindingResponse) => void;
}

const FILTER_PILLS: Array<{ key: QuickFilterKey; label: string }> = [
  { key: 'ALL', label: 'All' },
  { key: 'ACTIVE', label: 'Active' },
  { key: 'ZOMBIE', label: 'Zombie' },
  { key: 'WORKING_TREE', label: 'Working Tree' },
  { key: 'HIGH_CONFIDENCE', label: 'High Confidence' },
  { key: 'SUPPRESSED', label: 'Suppressed' },
];

export function FindingsTable({
  findings,
  totalCount,
  loading = false,
  quickFilter,
  onQuickFilterChange,
  searchQuery,
  onSearchQueryChange,
  selectedFindingId,
  onSelectFinding,
}: FindingsTableProps) {
  const rowRefs = useRef<Array<HTMLTableRowElement | null>>([]);

  const handleRowKeyDown = (
    e: KeyboardEvent<HTMLTableRowElement>,
    idx: number,
    finding: FindingResponse,
  ) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      onSelectFinding(finding);
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      const next = rowRefs.current[Math.min(findings.length - 1, idx + 1)];
      next?.focus();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      const prev = rowRefs.current[Math.max(0, idx - 1)];
      prev?.focus();
    }
  };

  return (
    <section
      aria-label="Findings explorer"
      className="min-w-0 max-w-full overflow-hidden rounded-2xl border border-[#E4E4E7] bg-white"
    >
      <div className="flex flex-col gap-3 border-b border-[#E4E4E7] p-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter findings">
          {FILTER_PILLS.map((pill) => {
            const active = quickFilter === pill.key;
            return (
              <button
                key={pill.key}
                type="button"
                aria-pressed={active}
                onClick={() => onQuickFilterChange(pill.key)}
                className={`cursor-pointer rounded-full border px-3 py-1.5 text-xs font-medium transition-colors ${
                  active
                    ? 'border-[#09090B] bg-[#09090B] text-white'
                    : 'border-[#E4E4E7] bg-[#FAFAFA] text-[#52525C] hover:border-[#09090B]/30 hover:text-[#09090B]'
                }`}
              >
                {pill.label}
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-3">
          <div className="relative w-full lg:w-72">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#71717B]"
              aria-hidden="true"
            />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => onSearchQueryChange(e.target.value)}
              placeholder="Search path, rule, SHA, author..."
              aria-label="Search findings"
              className="w-full rounded-full border border-[#E4E4E7] bg-[#FAFAFA] py-1.5 pl-8 pr-3 text-xs text-[#09090B] placeholder-[#71717B] transition-colors focus:border-[#2559ED] focus:bg-white focus:outline-none"
            />
          </div>
          <span className="shrink-0 font-mono text-xs tabular-nums text-[#71717B]">
            {totalCount} shown
          </span>
        </div>
      </div>

      {/* Mobile stacked cards (< md) for zero horizontal overflow & legible triage */}
      <div className="divide-y divide-[#F4F4F5] md:hidden">
        {loading ? (
          Array.from({ length: 4 }).map((_, idx) => (
            <div key={idx} className="animate-pulse p-4">
              <div className="h-14 w-full rounded-xl bg-[#F4F4F5]" />
            </div>
          ))
        ) : findings.length === 0 ? (
          <div className="px-4 py-10 text-center">
            <div className="mx-auto flex max-w-sm flex-col items-center">
              <ShieldCheck className="h-7 w-7 text-[#16A34A]" aria-hidden="true" />
              <p className="mt-2 text-sm font-medium text-[#09090B]">
                No findings match the current filter
              </p>
              <p className="mt-1 text-xs text-[#71717B]">
                Try switching to &ldquo;All&rdquo; or clearing your search query.
              </p>
            </div>
          </div>
        ) : (
          findings.map((finding) => {
            const isSelected = finding.id === selectedFindingId;
            return (
              <button
                key={finding.id}
                type="button"
                onClick={() => onSelectFinding(finding)}
                className={`block w-full cursor-pointer px-4 py-3.5 text-left transition-colors ${
                  isSelected ? 'bg-[#EFF6FF]/80' : 'hover:bg-[#FAFAFA]'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <LifecycleBadge status={finding.status} />
                    <SeverityBadge severity={finding.severity} />
                  </div>
                  <TriageBadge state={finding.triage_state} />
                </div>
                <div className="mt-2 flex items-center justify-between gap-2">
                  <span className="truncate text-xs font-semibold text-[#09090B]">
                    {finding.rule_name}
                  </span>
                  <span className="shrink-0 text-[11px] text-[#71717B]">
                    {finding.provider}
                  </span>
                </div>
                <code className="mt-1.5 block truncate rounded-md border border-[#E4E4E7] bg-[#FAFAFA] px-2 py-1 font-mono text-[11px] text-[#27272A]">
                  {finding.masked_secret}
                </code>
                <div className="mt-1.5 flex items-center justify-between gap-2 font-mono text-[11px] text-[#71717B]">
                  <span className="truncate">
                    {finding.file_path}:{finding.line_number}
                  </span>
                  <span className="shrink-0">
                    {shortSha(finding.commit_sha || finding.introduced_commit)}
                  </span>
                </div>
              </button>
            );
          })
        )}
      </div>

      {/* Desktop tabular view (md+) */}
      <div className="hidden w-full max-w-full overflow-x-auto md:block">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-[#E4E4E7] bg-[#FAFAFA] text-[11px] font-semibold uppercase tracking-wider text-[#71717B]">
              <th scope="col" className="px-3 py-2.5">Lifecycle</th>
              <th scope="col" className="px-2.5 py-2.5">Severity</th>
              <th scope="col" className="px-2.5 py-2.5">Rule &amp; Provider</th>
              <th scope="col" className="px-2.5 py-2.5">Masked Preview</th>
              <th scope="col" className="px-2.5 py-2.5">File &amp; Commit</th>
              <th scope="col" className="px-2.5 py-2.5">Confidence</th>
              <th
                scope="col"
                title="Shannon entropy (0–8): measures character randomness. Higher numbers indicate generated secrets rather than regular words."
                className="px-2.5 py-2.5 text-right"
              >
                <span className="cursor-help border-b border-dotted border-[#A1A1AB]">
                  Randomness
                </span>
              </th>
              <th
                scope="col"
                title="Triage decision for this finding: Open, Resolved (key rotated), False Positive (suppressed), or Acknowledged."
                className="px-2.5 py-2.5"
              >
                <span className="cursor-help border-b border-dotted border-[#A1A1AB]">
                  Review Status
                </span>
              </th>
              <th scope="col" className="w-7 px-2 py-2.5">
                <span className="sr-only">Inspect</span>
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#F4F4F5]">
            {loading ? (
              Array.from({ length: 5 }).map((_, idx) => (
                <tr key={idx} className="animate-pulse">
                  <td colSpan={9} className="px-4 py-3">
                    <div className="h-5 w-full rounded bg-[#F4F4F5]" />
                  </td>
                </tr>
              ))
            ) : findings.length === 0 ? (
              <tr>
                <td colSpan={9} className="px-4 py-12 text-center">
                  <div className="mx-auto flex max-w-md flex-col items-center">
                    <ShieldCheck className="h-7 w-7 text-[#16A34A]" aria-hidden="true" />
                    <p className="mt-2 text-sm font-medium text-[#09090B]">
                      No findings match the current filter
                    </p>
                    <p className="mt-1 text-xs text-[#71717B]">
                      Try switching to &ldquo;All&rdquo; or clearing your search query.
                    </p>
                  </div>
                </td>
              </tr>
            ) : (
              findings.map((finding, idx) => {
                const isSelected = finding.id === selectedFindingId;
                return (
                  <tr
                    key={finding.id}
                    ref={(el) => {
                      rowRefs.current[idx] = el;
                    }}
                    tabIndex={0}
                    aria-current={isSelected ? 'true' : undefined}
                    onClick={() => onSelectFinding(finding)}
                    onKeyDown={(e) => handleRowKeyDown(e, idx, finding)}
                    className={`cursor-pointer transition-colors focus-visible:bg-[#EFF6FF] ${
                      isSelected
                        ? 'bg-[#EFF6FF]/80 hover:bg-[#EFF6FF]'
                        : 'hover:bg-[#FAFAFA]'
                    }`}
                  >
                    <td className="whitespace-nowrap px-3 py-3">
                      <LifecycleBadge status={finding.status} />
                    </td>
                    <td className="whitespace-nowrap px-2.5 py-3">
                      <SeverityBadge severity={finding.severity} />
                    </td>
                    <td className="max-w-[170px] px-2.5 py-3">
                      <div className="truncate font-semibold text-[#09090B]">
                        {finding.rule_name}
                      </div>
                      <div className="truncate text-[11px] text-[#71717B]">
                        {finding.provider}
                      </div>
                    </td>
                    <td className="max-w-[165px] px-2.5 py-3">
                      <code className="block truncate rounded-md border border-[#E4E4E7] bg-[#FAFAFA] px-2 py-0.5 font-mono text-[11px] text-[#27272A]">
                        {finding.masked_secret}
                      </code>
                    </td>
                    <td className="max-w-[175px] px-2.5 py-3">
                      <div className="truncate font-mono text-[11px] font-medium text-[#09090B]">
                        {finding.file_path}:{finding.line_number}
                      </div>
                      <div className="mt-0.5 flex items-center gap-1.5 font-mono text-[10px] text-[#71717B]">
                        <span>{shortSha(finding.commit_sha || finding.introduced_commit)}</span>
                        {finding.branch && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="truncate">{finding.branch}</span>
                          </>
                        )}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-2.5 py-3">
                      <ConfidenceBadge confidence={finding.confidence} />
                    </td>
                    <td className="whitespace-nowrap px-2.5 py-3 text-right font-mono tabular-nums text-[#27272A]">
                      {finding.entropy.toFixed(2)}
                    </td>
                    <td className="whitespace-nowrap px-2.5 py-3">
                      <TriageBadge state={finding.triage_state} />
                    </td>
                    <td className="px-2 py-3 text-right text-[#A1A1AB]">
                      <ChevronRight className="inline h-4 w-4" aria-hidden="true" />
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
