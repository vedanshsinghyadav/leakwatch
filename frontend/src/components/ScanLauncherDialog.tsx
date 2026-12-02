import { type FormEvent, useEffect, useState } from 'react';
import {
  Root as Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogOverlay,
  DialogPortal,
  DialogTitle,
} from '@animate-ui/react/primitives/radix-ui/dialog';
import { Button } from '@animate-ui/react/primitives/buttons/button';
import {
  Tabs,
  TabsContent,
  TabsContents,
  TabsHighlight,
  TabsHighlightItem,
  TabsList,
  TabsTrigger,
} from '@animate-ui/react/primitives/tabs';
import { ease, scale, spring, useTempoTransition } from '@animate-ui/react/utils/motion';
import {
  AlertCircle,
  FolderGit2,
  GitBranch,
  KeyRound,
  Loader2,
  Play,
  Search,
  Star,
  X,
} from 'lucide-react';
import { ApiError, listGitHubRepos } from '../api/client';
import type { CreateScanRequest, GitHubRepoItem, TargetType } from '../types/leakwatch';

interface ScanLauncherDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onLaunchScan: (payload: CreateScanRequest) => Promise<void>;
}

export function ScanLauncherDialog({
  open,
  onOpenChange,
  onLaunchScan,
}: ScanLauncherDialogProps) {
  const [targetType, setTargetType] = useState<TargetType>('local');
  const [localPath, setLocalPath] = useState('');
  const [githubTarget, setGithubTarget] = useState('');
  const [githubOwnerQuery, setGithubOwnerQuery] = useState('');
  const [githubRepos, setGithubRepos] = useState<GitHubRepoItem[]>([]);
  const [loadingRepos, setLoadingRepos] = useState(false);
  const [repoPickerError, setRepoPickerError] = useState<string | null>(null);

  const [githubToken, setGithubToken] = useState('');
  const [maxCommits, setMaxCommits] = useState('500');
  const [includeLowConfidence, setIncludeLowConfidence] = useState(false);
  const [scanWorkingTree, setScanWorkingTree] = useState(true);

  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const dialogEnter = useTempoTransition(spring.dialog);
  const dialogExit = useTempoTransition({ duration: 0.16, ease: ease.away });
  const overlayEnter = useTempoTransition({ duration: 0.2, ease: ease.soft });
  const highlightTransition = useTempoTransition(spring.highlight);
  const tabTransition = useTempoTransition({ duration: 0.18, ease: ease.out });

  useEffect(() => {
    if (!open) {
      setGithubToken('');
      setSubmitError(null);
      setRepoPickerError(null);
    }
  }, [open]);

  const handleFetchOwnerRepos = async () => {
    const owner = githubOwnerQuery.trim();
    if (!owner) {
      setRepoPickerError('Enter a GitHub organization or username first.');
      return;
    }
    setLoadingRepos(true);
    setRepoPickerError(null);
    try {
      const res = await listGitHubRepos(owner, githubToken || null);
      setGithubRepos(res.repos);
      if (res.repos.length === 0) {
        setRepoPickerError(`No public repositories found for '${res.owner}'.`);
      }
    } catch (err) {
      setGithubRepos([]);
      setRepoPickerError(
        err instanceof ApiError
          ? err.detail
          : 'Unable to fetch GitHub repositories.',
      );
    } finally {
      setLoadingRepos(false);
    }
  };

  const handleSubmit = async (ev: FormEvent) => {
    ev.preventDefault();
    setSubmitError(null);

    const parsedMax = Number.parseInt(maxCommits, 10);
    if (Number.isNaN(parsedMax) || parsedMax < 0 || parsedMax > 100_000) {
      setSubmitError('Max commits must be between 0 (full history) and 100,000.');
      return;
    }

    if (targetType === 'local' && !localPath.trim()) {
      setSubmitError('Enter a local repository or directory path to scan.');
      return;
    }
    if (targetType === 'github_repo' && !githubTarget.trim()) {
      setSubmitError('Enter a public GitHub repository (owner/repo or URL) or pick one above.');
      return;
    }

    const payload: CreateScanRequest = {
      target_type: targetType,
      target:
        targetType === 'local'
          ? localPath.trim()
          : targetType === 'github_repo'
            ? githubTarget.trim()
            : 'demo',
      github_token:
        targetType === 'github_repo' && githubToken.trim()
          ? githubToken.trim()
          : null,
      max_commits: parsedMax,
      include_low_confidence: includeLowConfidence,
      scan_working_tree: targetType === 'local' ? scanWorkingTree : false,
    };

    setSubmitting(true);
    try {
      await onLaunchScan(payload);
      setGithubToken('');
      onOpenChange(false);
    } catch (err) {
      setSubmitError(
        err instanceof ApiError ? err.detail : 'Failed to launch scan.',
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogPortal>
        <DialogOverlay
          transition={overlayEnter}
          exitTransition={dialogExit}
          className="fixed inset-0 z-50 bg-[#09090B]/50 backdrop-blur-[2px]"
        />
        <DialogContent
          transition={dialogEnter}
          exitTransition={dialogExit}
          className="fixed inset-0 z-50 m-auto h-fit max-h-[90vh] w-[calc(100%-2rem)] max-w-2xl overflow-y-auto rounded-3xl border border-[#E4E4E7] bg-white p-6 shadow-2xl"
        >
          <div className="flex items-start justify-between gap-4">
            <div>
              <DialogTitle className="text-lg font-semibold tracking-tight text-[#09090B]">
                Launch Secret Lifecycle Audit
              </DialogTitle>
              <DialogDescription className="mt-1 text-xs text-[#71717B]">
                Audit a local repository, browse a public GitHub repo, or run the built-in 6-commit demo.
              </DialogDescription>
            </div>
            <DialogClose
              aria-label="Close scan dialog"
              className="flex h-9 w-9 cursor-pointer items-center justify-center rounded-full border border-[#E4E4E7] bg-[#FAFAFA] text-[#52525C] transition-colors hover:border-[#09090B]/40 hover:text-[#09090B]"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </DialogClose>
          </div>

          <form onSubmit={(e) => void handleSubmit(e)} className="mt-5 space-y-5">
            <Tabs
              value={targetType}
              onValueChange={(v) => {
                setSubmitError(null);
                if (v === 'local' || v === 'github_repo' || v === 'demo') {
                  if (v !== 'github_repo') {
                    setGithubToken('');
                  }
                  setTargetType(v);
                }
              }}
            >
              <div className="rounded-full border border-[#E4E4E7] bg-[#FAFAFA] p-1">
                <TabsHighlight
                  transition={highlightTransition}
                  className="rounded-full bg-[#09090B]"
                >
                  <TabsList className="grid w-full grid-cols-3 gap-1">
                    <TabsHighlightItem value="local">
                      <TabsTrigger
                        type="button"
                        value="local"
                        className="relative z-10 flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-full px-3 py-2 text-xs font-medium text-[#52525C] transition-colors data-[state=active]:bg-[#09090B] data-[state=active]:text-white"
                      >
                        <FolderGit2 className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Local Repo</span>
                      </TabsTrigger>
                    </TabsHighlightItem>
                    <TabsHighlightItem value="github_repo">
                      <TabsTrigger
                        type="button"
                        value="github_repo"
                        className="relative z-10 flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-full px-3 py-2 text-xs font-medium text-[#52525C] transition-colors data-[state=active]:bg-[#09090B] data-[state=active]:text-white"
                      >
                        <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>GitHub Repo</span>
                      </TabsTrigger>
                    </TabsHighlightItem>
                    <TabsHighlightItem value="demo">
                      <TabsTrigger
                        type="button"
                        value="demo"
                        className="relative z-10 flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-full px-3 py-2 text-xs font-medium text-[#52525C] transition-colors data-[state=active]:bg-[#09090B] data-[state=active]:text-white"
                      >
                        <Play className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>1-Click Demo</span>
                      </TabsTrigger>
                    </TabsHighlightItem>
                  </TabsList>
                </TabsHighlight>
              </div>

              <TabsContents transition={tabTransition} className="mt-4">
                <TabsContent value="local" className="space-y-3">
                  <div>
                    <label
                      htmlFor="local-repo-path"
                      className="block text-xs font-medium text-[#27272A]"
                    >
                      Local Repository or Directory Path
                    </label>
                    <input
                      id="local-repo-path"
                      type="text"
                      value={localPath}
                      onChange={(e) => setLocalPath(e.target.value)}
                      placeholder="/Users/you/projects/my-service"
                      className="mt-1.5 w-full rounded-xl border border-[#E4E4E7] bg-[#FAFAFA] px-3.5 py-2.5 font-mono text-xs text-[#09090B] placeholder-[#A1A1AB] focus:border-[#2559ED] focus:bg-white focus:outline-none"
                    />
                    <p className="mt-1.5 text-[11px] text-[#71717B]">
                      Scans <code className="font-mono text-[#09090B]">HEAD</code>, live branches, git commit history, and optionally uncommitted working-tree files.
                    </p>
                  </div>

                  <label className="flex cursor-pointer items-center gap-2 text-xs text-[#27272A]">
                    <input
                      type="checkbox"
                      checked={scanWorkingTree}
                      onChange={(e) => setScanWorkingTree(e.target.checked)}
                      className="h-4 w-4 rounded border-[#D4D4D8] accent-[#2559ED]"
                    />
                    <span>Include uncommitted working tree changes</span>
                  </label>
                </TabsContent>

                <TabsContent value="github_repo" className="space-y-4">
                  <div className="rounded-2xl border border-[#E4E4E7] bg-[#FAFAFA] p-4">
                    <label
                      htmlFor="github-owner-picker"
                      className="block text-xs font-medium text-[#27272A]"
                    >
                      GitHub Org / User Repo Picker
                    </label>
                    <div className="mt-1.5 flex gap-2">
                      <input
                        id="github-owner-picker"
                        type="text"
                        value={githubOwnerQuery}
                        onChange={(e) => setGithubOwnerQuery(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') {
                            e.preventDefault();
                            void handleFetchOwnerRepos();
                          }
                        }}
                        placeholder="e.g., octocat or vercel"
                        className="w-full rounded-xl border border-[#E4E4E7] bg-white px-3.5 py-2 font-mono text-xs text-[#09090B] placeholder-[#A1A1AB] focus:border-[#2559ED] focus:outline-none"
                      />
                      <Button
                        type="button"
                        tapScale={scale.press}
                        disabled={loadingRepos}
                        onClick={() => void handleFetchOwnerRepos()}
                        className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-full border border-[#E4E4E7] bg-white px-4 py-2 text-xs font-medium text-[#09090B] transition-colors hover:border-[#09090B]/40 disabled:opacity-60"
                      >
                        {loadingRepos ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                        ) : (
                          <Search className="h-3.5 w-3.5 text-[#2559ED]" aria-hidden="true" />
                        )}
                        Fetch Repos
                      </Button>
                    </div>

                    {repoPickerError && (
                      <p className="mt-2 text-xs text-[#DC2626]">{repoPickerError}</p>
                    )}

                    {githubRepos.length > 0 && (
                      <ul
                        aria-label="Available GitHub repositories"
                        className="mt-3 max-h-40 space-y-1 overflow-y-auto rounded-xl border border-[#E4E4E7] bg-white p-1.5"
                      >
                        {githubRepos.map((repo) => {
                          const selected = githubTarget === repo.full_name;
                          return (
                            <li key={repo.full_name}>
                              <button
                                type="button"
                                onClick={() => setGithubTarget(repo.full_name)}
                                className={`flex w-full cursor-pointer items-center justify-between gap-2 rounded-lg px-3 py-1.5 text-left text-xs transition-colors ${
                                  selected
                                    ? 'bg-[#EFF6FF] text-[#2559ED]'
                                    : 'text-[#27272A] hover:bg-[#FAFAFA]'
                                }`}
                              >
                                <div className="min-w-0">
                                  <div className="truncate font-mono font-medium">
                                    {repo.full_name}
                                  </div>
                                  {repo.description && (
                                    <div className="truncate text-[11px] text-[#71717B]">
                                      {repo.description}
                                    </div>
                                  )}
                                </div>
                                <span className="inline-flex shrink-0 items-center gap-1 font-mono text-[11px] tabular-nums text-[#71717B]">
                                  <Star className="h-3 w-3 text-[#D97706]" aria-hidden="true" />
                                  {repo.stars}
                                </span>
                              </button>
                            </li>
                          );
                        })}
                      </ul>
                    )}
                  </div>

                  <div>
                    <label
                      htmlFor="github-target-input"
                      className="block text-xs font-medium text-[#27272A]"
                    >
                      Repository Reference (owner/repo or URL)
                    </label>
                    <input
                      id="github-target-input"
                      type="text"
                      value={githubTarget}
                      onChange={(e) => setGithubTarget(e.target.value)}
                      placeholder="owner/repository or https://github.com/owner/repository"
                      className="mt-1.5 w-full rounded-xl border border-[#E4E4E7] bg-[#FAFAFA] px-3.5 py-2.5 font-mono text-xs text-[#09090B] placeholder-[#A1A1AB] focus:border-[#2559ED] focus:bg-white focus:outline-none"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="github-pat-input"
                      className="flex items-center gap-1.5 text-xs font-medium text-[#27272A]"
                    >
                      <KeyRound className="h-3.5 w-3.5 text-[#D97706]" aria-hidden="true" />
                      Optional GitHub Token (PAT)
                    </label>
                    <input
                      id="github-pat-input"
                      type="password"
                      autoComplete="off"
                      value={githubToken}
                      onChange={(e) => setGithubToken(e.target.value)}
                      placeholder="ghp_... (optional, increases GitHub API rate limit)"
                      className="mt-1.5 w-full rounded-xl border border-[#E4E4E7] bg-[#FAFAFA] px-3.5 py-2.5 font-mono text-xs text-[#09090B] placeholder-[#A1A1AB] focus:border-[#2559ED] focus:bg-white focus:outline-none"
                    />
                    <p className="mt-1 text-[11px] text-[#71717B]">
                      Held in memory for this scan only—never written to SQLite, logs, or browser storage.
                    </p>
                  </div>
                </TabsContent>

                <TabsContent value="demo">
                  <div className="rounded-2xl border border-[#BBF7D0] bg-[#F0FDF4] p-4 text-xs text-[#27272A]">
                    <p className="font-semibold text-[#15803D]">
                      Seeded 6-Commit Synthetic FinTech Repository
                    </p>
                    <p className="mt-1.5 leading-relaxed text-[#27272A]">
                      Creates or reuses <code className="font-mono font-semibold text-[#09090B]">leakwatch/.demo-repo</code>{' '}
                      containing synthetic <span className="font-semibold text-[#DC2626]">ACTIVE</span> keys in{' '}
                      <code className="font-mono font-semibold text-[#09090B]">HEAD</code>, deleted{' '}
                      <span className="font-semibold text-[#B45309]">ZOMBIE</span> credentials in commit history, and
                      intentional test placeholders to demonstrate context-aware suppression.
                    </p>
                  </div>
                </TabsContent>
              </TabsContents>
            </Tabs>

            <div className="grid grid-cols-1 gap-3 rounded-2xl border border-[#E4E4E7] bg-[#FAFAFA] p-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="max-commits-input"
                  className="block text-xs font-medium text-[#27272A]"
                >
                  Max History Commits (0 = full history)
                </label>
                <input
                  id="max-commits-input"
                  type="number"
                  min={0}
                  max={100000}
                  value={maxCommits}
                  onChange={(e) => setMaxCommits(e.target.value)}
                  className="mt-1.5 w-full rounded-xl border border-[#E4E4E7] bg-white px-3 py-2 font-mono text-xs tabular-nums text-[#09090B] focus:border-[#2559ED] focus:outline-none"
                />
              </div>

              <div className="flex items-end pb-1.5">
                <label className="flex cursor-pointer items-center gap-2 text-xs text-[#27272A]">
                  <input
                    type="checkbox"
                    checked={includeLowConfidence}
                    onChange={(e) => setIncludeLowConfidence(e.target.checked)}
                    className="h-4 w-4 rounded border-[#D4D4D8] accent-[#2559ED]"
                  />
                  <span>Include low-confidence test/mock candidates</span>
                </label>
              </div>
            </div>

            {submitError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-2xl border border-[#FECACA] bg-[#FEF2F2] px-3.5 py-2.5 text-xs text-[#DC2626]"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#DC2626]" aria-hidden="true" />
                <span>{submitError}</span>
              </div>
            )}

            <div className="flex items-center justify-end gap-2.5 border-t border-[#E4E4E7] pt-4">
              <DialogClose asChild>
                <button
                  type="button"
                  className="cursor-pointer rounded-full border border-[#E4E4E7] bg-white px-4 py-2 text-xs font-medium text-[#52525C] transition-colors hover:border-[#09090B]/40 hover:text-[#09090B]"
                >
                  Cancel
                </button>
              </DialogClose>
              <Button
                type="submit"
                disabled={submitting}
                tapScale={scale.press}
                className="inline-flex cursor-pointer items-center gap-2 rounded-full bg-[#09090B] px-5 py-2 text-xs font-semibold text-white transition-colors hover:bg-[#18181B] disabled:opacity-60"
              >
                {submitting && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
                {submitting ? 'Launching Audit...' : 'Start Audit'}
              </Button>
            </div>
          </form>
        </DialogContent>
      </DialogPortal>
    </Dialog>
  );
}
