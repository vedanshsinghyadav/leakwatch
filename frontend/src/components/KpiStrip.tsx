import { CountingNumber } from '@animate-ui/react/primitives/texts/counting-number';
import { ease, useTempoTransition } from '@animate-ui/react/utils/motion';
import { Flame, Ghost, GitCommitHorizontal, ShieldCheck } from 'lucide-react';
import type { ScanResponse } from '../types/leakwatch';

interface KpiStripProps {
  scan: ScanResponse | null;
  loading?: boolean;
}

export function KpiStrip({ scan, loading = false }: KpiStripProps) {
  const numberTransition = useTempoTransition({ duration: 0.22, ease: ease.out });

  if (loading) {
    return (
      <div
        className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4"
        aria-busy="true"
        aria-label="Loading scan metrics"
      >
        {Array.from({ length: 4 }).map((_, idx) => (
          <div
            key={idx}
            className="h-28 animate-pulse rounded-2xl border border-[#E4E4E7] bg-white p-5"
          >
            <div className="h-3 w-24 rounded bg-[#F4F4F5]" />
            <div className="mt-4 h-7 w-16 rounded bg-[#F4F4F5]" />
          </div>
        ))}
      </div>
    );
  }

  const activeCount = scan?.active_count ?? 0;
  const zombieCount = scan?.zombie_count ?? 0;
  const highConfCount = scan?.high_confidence_count ?? 0;
  const totalFindings = scan?.findings_count ?? 0;
  const commitsAudited = scan?.commits_scanned ?? 0;
  const workingTreeCount = scan?.working_tree_count ?? 0;

  const activePct = totalFindings > 0 ? Math.round((activeCount / totalFindings) * 100) : 0;
  const zombiePct = totalFindings > 0 ? Math.round((zombieCount / totalFindings) * 100) : 0;
  const highPct = totalFindings > 0 ? Math.round((highConfCount / totalFindings) * 100) : 0;

  const cards = [
    {
      label: 'Active in HEAD',
      value: activeCount,
      pill: activeCount > 0 ? `${activePct}% of leaks` : 'Clean HEAD',
      baseline:
        workingTreeCount > 0
          ? `+${workingTreeCount} uncommitted in working tree`
          : 'Live credentials in current branches',
      icon: Flame,
      pillClass:
        activeCount > 0
          ? 'bg-[#FEF2F2] text-[#DC2626]'
          : 'bg-[#F0FDF4] text-[#15803D]',
      iconClass:
        activeCount > 0
          ? 'bg-[#FEF2F2] text-[#DC2626]'
          : 'bg-[#F0FDF4] text-[#16A34A]',
    },
    {
      label: 'Zombie Secrets',
      value: zombieCount,
      pill: zombieCount > 0 ? `${zombiePct}% in history` : '0 zombies',
      baseline: 'Deleted from HEAD, still in .git commits',
      icon: Ghost,
      pillClass:
        zombieCount > 0
          ? 'bg-[#FFFBEB] text-[#B45309]'
          : 'bg-[#F4F4F5] text-[#71717B]',
      iconClass:
        zombieCount > 0
          ? 'bg-[#FFFBEB] text-[#D97706]'
          : 'bg-[#F4F4F5] text-[#71717B]',
    },
    {
      label: 'High Confidence',
      value: highConfCount,
      pill: totalFindings > 0 ? `${highPct}% verified` : '0 findings',
      baseline: `${totalFindings} total findings after AST filtering`,
      icon: ShieldCheck,
      pillClass: 'bg-[#EFF6FF] text-[#2559ED]',
      iconClass: 'bg-[#EFF6FF] text-[#2559ED]',
    },
    {
      label: 'Commits Audited',
      value: commitsAudited,
      pill: `${scan?.files_scanned ?? 0} files`,
      baseline: scan?.default_branch ? `Branch ${scan.default_branch} + history` : 'Repository tree scanned',
      icon: GitCommitHorizontal,
      pillClass: 'bg-[#F4F4F5] text-[#52525C]',
      iconClass: 'bg-[#F4F4F5] text-[#27272A]',
    },
  ];

  return (
    <section
      aria-label="Audit telemetry summary"
      className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4"
    >
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <div
            key={card.label}
            className="flex flex-col justify-between rounded-2xl border border-[#E4E4E7] bg-white p-4 transition-colors hover:border-[#D4D4D8]"
          >
            <div className="flex items-center gap-2.5">
              <span
                className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-xl ${card.iconClass}`}
              >
                <Icon className="h-4 w-4" aria-hidden="true" />
              </span>
              <span className="truncate text-xs font-medium text-[#52525C]">{card.label}</span>
            </div>

            <div className="mt-3 flex items-center gap-2.5">
              <CountingNumber
                number={card.value}
                transition={numberTransition}
                className="font-mono text-2xl font-bold tracking-tight tabular-nums text-[#09090B]"
              />
              <span
                className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${card.pillClass}`}
              >
                {card.pill}
              </span>
            </div>

            <p className="mt-1.5 truncate text-[11px] text-[#71717B]">{card.baseline}</p>
          </div>
        );
      })}
    </section>
  );
}
