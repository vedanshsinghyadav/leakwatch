import { FolderGit2, GitBranch, History, Play, ShieldCheck, Terminal } from 'lucide-react';
import { PillButton } from './PillButton';

interface EmptyStateProps {
  onLaunchDemo: () => void;
  onOpenNewScan: () => void;
  isLaunchingDemo: boolean;
}

export function EmptyState({
  onLaunchDemo,
  onOpenNewScan,
  isLaunchingDemo,
}: EmptyStateProps) {
  return (
    <section
      aria-label="LeakWatch getting started"
      className="lw-dot-grid mx-auto flex max-w-4xl flex-col items-center justify-center rounded-3xl border border-[#E4E4E7] bg-white px-6 py-12 text-center shadow-xs"
    >
      <div className="mb-5 flex h-14 w-14 items-center justify-center rounded-2xl bg-[#09090B] text-white shadow-md">
        <ShieldCheck className="h-7 w-7 text-[#4CC6EB]" aria-hidden="true" />
      </div>

      <h1 className="text-2xl font-medium tracking-tight text-[#09090B] sm:text-3xl">
        Audit Git History for Active &amp; Zombie Secrets
      </h1>
      <p className="mt-3 max-w-2xl text-sm leading-relaxed text-[#71717B]">
        LeakWatch passively scans commit trees, branch tips, and working directories to surface credentials
        still live in <code className="rounded bg-[#F4F4F5] px-1.5 py-0.5 font-mono text-xs text-[#09090B]">HEAD</code>{' '}
        or deleted in past commits—while filtering out test mocks and lockfiles.
      </p>

      <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
        <PillButton
          type="button"
          variant="dark"
          size="lg"
          onClick={onLaunchDemo}
          disabled={isLaunchingDemo}
          iconLeft={<Play className="h-4 w-4 fill-current text-[#4CC6EB]" aria-hidden="true" />}
        >
          {isLaunchingDemo ? 'Starting Demo Audit...' : 'Run Demo Repo Audit'}
        </PillButton>

        <PillButton
          type="button"
          variant="light"
          size="lg"
          onClick={onOpenNewScan}
          iconLeft={<FolderGit2 className="h-4 w-4 text-[#2559ED]" aria-hidden="true" />}
        >
          New Scan (Local / GitHub)
        </PillButton>
      </div>

      <div className="mt-10 grid w-full grid-cols-1 gap-4 text-left sm:grid-cols-3">
        <div className="rounded-2xl border border-[#E4E4E7] bg-[#FAFAFA] p-4">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[#2559ED]">
            <GitBranch className="h-4 w-4" aria-hidden="true" />
            1. Pick Target
          </div>
          <p className="mt-2 text-xs leading-relaxed text-[#52525C]">
            Point to a local repository path, browse any GitHub org/user via the Repo Picker, or launch the seeded 6-commit demo repo.
          </p>
        </div>

        <div className="rounded-2xl border border-[#E4E4E7] bg-[#FAFAFA] p-4">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[#B45309]">
            <History className="h-4 w-4" aria-hidden="true" />
            2. Track Lifecycles
          </div>
          <p className="mt-2 text-xs leading-relaxed text-[#52525C]">
            Correlates <code className="font-mono text-[#09090B]">HEAD</code> snapshots with historical additions and removals to isolate{' '}
            <span className="font-semibold text-[#DC2626]">ACTIVE</span> vs. <span className="font-semibold text-[#B45309]">ZOMBIE</span> leaks.
          </p>
        </div>

        <div className="rounded-2xl border border-[#E4E4E7] bg-[#FAFAFA] p-4">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[#15803D]">
            <Terminal className="h-4 w-4" aria-hidden="true" />
            3. Remediate &amp; Prevent
          </div>
          <p className="mt-2 text-xs leading-relaxed text-[#52525C]">
            Inspect redacted diffs, copy targeted <code className="font-mono text-[#09090B]">git filter-repo</code> commands, export reports, and install offline pre-commit hooks.
          </p>
        </div>
      </div>
    </section>
  );
}
