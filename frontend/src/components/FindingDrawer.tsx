import { useEffect, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import { Button } from '@animate-ui/react/primitives/buttons/button';
import { CopyButton, CopyButtonIcon } from '@animate-ui/react/primitives/buttons/copy';
import {
  Tabs,
  TabsContent,
  TabsContents,
  TabsHighlight,
  TabsHighlightItem,
  TabsList,
  TabsTrigger,
} from '@animate-ui/react/primitives/tabs';
import {
  ease,
  scale,
  spring,
  useShouldReduceMotion,
  useTempoTransition,
} from '@animate-ui/react/utils/motion';
import {
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  EyeOff,
  GitBranch,
  GitCommitHorizontal,
  ShieldAlert,
  User,
  X,
} from 'lucide-react';
import type { FindingResponse, TriageState } from '../types/leakwatch';
import { formatShortTimestamp, shellQuote, shortSha } from '../utils/format';
import { ConfidenceBadge, LifecycleBadge, SeverityBadge, TriageBadge } from './Badges';

interface FindingDrawerProps {
  finding: FindingResponse | null;
  onClose: () => void;
  onUpdateTriage: (
    findingId: number,
    triageState: TriageState,
    persistSuppression: boolean,
    reason?: string,
  ) => Promise<void>;
  updatingId: number | null;
}

export function FindingDrawer({
  finding,
  onClose,
  onUpdateTriage,
  updatingId,
}: FindingDrawerProps) {
  const [activeTab, setActiveTab] = useState<'context' | 'remediation'>('context');
  const [reason, setReason] = useState('');
  const reduce = useShouldReduceMotion();

  const sheetEnter = useTempoTransition({ duration: 0.22, ease: ease.soft });
  const sheetExit = useTempoTransition({ duration: 0.16, ease: ease.away });
  const backdropEnter = useTempoTransition({ duration: 0.2, ease: ease.soft });
  const highlightTransition = useTempoTransition(spring.highlight);
  const tabContentsTransition = useTempoTransition({ duration: 0.2, ease: ease.out });

  useEffect(() => {
    if (!finding) return;
    setReason(finding.triage_reason ?? '');
    setActiveTab('context');
  }, [finding]);

  useEffect(() => {
    if (!finding) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        ev.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [finding, onClose]);

  const filterRepoCommand = finding
    ? `git filter-repo --invert-paths --path ${shellQuote(finding.file_path)} --force`
    : '';

  const isBusy = finding !== null && updatingId === finding.id;

  return (
    <AnimatePresence>
      {finding && (
        <div
          className="fixed inset-0 z-50 flex justify-end"
          role="dialog"
          aria-modal="true"
          aria-labelledby="finding-drawer-title"
        >
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1, transition: backdropEnter }}
            exit={{ opacity: 0, transition: sheetExit }}
            onClick={onClose}
            className="fixed inset-0 bg-[#09090B]/45 backdrop-blur-[2px]"
          />

          <motion.aside
            initial={{ opacity: 0, x: reduce ? 0 : 48 }}
            animate={{ opacity: 1, x: 0, transition: sheetEnter }}
            exit={{ opacity: 0, x: reduce ? 0 : 48, transition: sheetExit }}
            className="relative z-10 flex h-full w-full max-w-2xl flex-col border-l border-[#E4E4E7] bg-white shadow-2xl"
          >
            {/* Header */}
            <div className="flex items-start justify-between gap-3 border-b border-[#E4E4E7] px-6 py-5">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <LifecycleBadge status={finding.status} />
                  <SeverityBadge severity={finding.severity} />
                  <TriageBadge state={finding.triage_state} />
                </div>
                <h2
                  id="finding-drawer-title"
                  className="mt-2.5 truncate text-lg font-semibold tracking-tight text-[#09090B]"
                >
                  {finding.rule_name}
                </h2>
                <p className="mt-0.5 truncate font-mono text-xs text-[#71717B]">
                  {finding.file_path}:{finding.line_number}
                </p>
              </div>

              <button
                type="button"
                onClick={onClose}
                aria-label="Close finding inspector"
                className="flex h-9 w-9 shrink-0 cursor-pointer items-center justify-center rounded-full border border-[#E4E4E7] bg-[#FAFAFA] text-[#52525C] transition-colors hover:border-[#09090B]/40 hover:text-[#09090B]"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            {/* Animated Tabs */}
            <Tabs
              value={activeTab}
              onValueChange={(val) =>
                setActiveTab(val === 'remediation' ? 'remediation' : 'context')
              }
              className="flex min-h-0 flex-1 flex-col"
            >
              <div className="border-b border-[#E4E4E7] bg-[#FAFAFA] px-6 py-2.5">
                <div className="inline-flex rounded-full border border-[#E4E4E7] bg-white p-1">
                  <TabsHighlight
                    transition={highlightTransition}
                    className="rounded-full bg-[#09090B]"
                  >
                    <TabsList className="inline-flex gap-1">
                      <TabsHighlightItem value="context">
                        <TabsTrigger
                          value="context"
                          className="relative z-10 cursor-pointer rounded-full px-3.5 py-1.5 text-xs font-medium text-[#52525C] transition-colors data-[state=active]:bg-[#09090B] data-[state=active]:text-white"
                        >
                          Context &amp; Lifecycle
                        </TabsTrigger>
                      </TabsHighlightItem>
                      <TabsHighlightItem value="remediation">
                        <TabsTrigger
                          value="remediation"
                          className="relative z-10 cursor-pointer rounded-full px-3.5 py-1.5 text-xs font-medium text-[#52525C] transition-colors data-[state=active]:bg-[#09090B] data-[state=active]:text-white"
                        >
                          Remediation &amp; Triage
                        </TabsTrigger>
                      </TabsHighlightItem>
                    </TabsList>
                  </TabsHighlight>
                </div>
              </div>

              <div className="min-h-0 flex-1 overflow-y-auto bg-[#FAFAFA] px-6 py-5">
                <TabsContents transition={tabContentsTransition}>
                  <TabsContent value="context" className="space-y-4">
                    <div className="rounded-2xl border border-[#E4E4E7] bg-white p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-[11px] font-semibold uppercase tracking-wider text-[#71717B]">
                          Redacted Credential Preview
                        </span>
                        <div className="flex items-center gap-2">
                          <ConfidenceBadge confidence={finding.confidence} />
                          <span
                            title="Shannon entropy (0–8): higher numbers mean higher randomness, typical of real API keys and tokens."
                            className="cursor-help font-mono text-xs font-medium tabular-nums text-[#2559ED]"
                          >
                            Randomness {finding.entropy.toFixed(2)}
                          </span>
                        </div>
                      </div>
                      <div className="mt-2.5 rounded-xl bg-[#09090B] px-3.5 py-2.5 font-mono text-xs text-white">
                        {finding.masked_secret}
                      </div>
                      <p className="mt-2.5 text-xs text-[#52525C]">
                        {finding.confidence_reason}
                      </p>
                      <p className="mt-1 text-[11px] text-[#71717B]">
                        Entropy (Randomness) measures character unpredictability on a 0–8 scale—values above 3.5 are usually real generated keys rather than placeholder text.
                      </p>
                      <div className="mt-2 font-mono text-[11px] text-[#71717B]">
                        Fingerprint: <span className="text-[#09090B]">{finding.fingerprint}</span>
                      </div>
                    </div>

                    <div className="rounded-2xl border border-[#E4E4E7] bg-white p-4">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-[#71717B]">
                        Redacted Source Context
                      </div>
                      <pre className="mt-2.5 overflow-x-auto rounded-xl bg-[#09090B] p-3.5 font-mono text-xs leading-relaxed text-[#E4E4E7]">
                        {finding.snippet || finding.line_text}
                      </pre>
                    </div>

                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div className="rounded-2xl border border-[#E4E4E7] bg-white p-4">
                        <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#71717B]">
                          <GitCommitHorizontal className="h-3.5 w-3.5 text-[#2559ED]" aria-hidden="true" />
                          Introduction &amp; Removal
                        </div>
                        <dl className="mt-3 space-y-2 text-xs">
                          <div className="flex justify-between gap-2">
                            <dt className="text-[#71717B]">Introduced:</dt>
                            <dd className="font-mono font-medium text-[#09090B]">
                              {shortSha(finding.introduced_commit || finding.commit_sha)}
                            </dd>
                          </div>
                          <div className="flex justify-between gap-2">
                            <dt className="text-[#71717B]">Introduced At:</dt>
                            <dd className="text-[#27272A]">
                              {formatShortTimestamp(finding.introduced_at)}
                            </dd>
                          </div>
                          <div className="flex justify-between gap-2">
                            <dt className="text-[#71717B]">Removed:</dt>
                            <dd className="font-mono font-medium text-[#B45309]">
                              {finding.removed_commit
                                ? shortSha(finding.removed_commit)
                                : 'Still in HEAD'}
                            </dd>
                          </div>
                          {finding.removed_at && (
                            <div className="flex justify-between gap-2">
                              <dt className="text-[#71717B]">Removed At:</dt>
                              <dd className="text-[#27272A]">
                                {formatShortTimestamp(finding.removed_at)}
                              </dd>
                            </div>
                          )}
                        </dl>
                      </div>

                      <div className="rounded-2xl border border-[#E4E4E7] bg-white p-4">
                        <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#71717B]">
                          <User className="h-3.5 w-3.5 text-[#2559ED]" aria-hidden="true" />
                          Commit Attribution
                        </div>
                        <dl className="mt-3 space-y-2 text-xs">
                          <div className="flex justify-between gap-2">
                            <dt className="text-[#71717B]">Author:</dt>
                            <dd className="truncate font-medium text-[#09090B]">
                              {finding.author_name || 'Working Tree'}
                            </dd>
                          </div>
                          {finding.author_email && (
                            <div className="flex justify-between gap-2">
                              <dt className="text-[#71717B]">Email:</dt>
                              <dd className="truncate font-mono text-[11px] text-[#52525C]">
                                {finding.author_email}
                              </dd>
                            </div>
                          )}
                          <div className="flex justify-between gap-2">
                            <dt className="text-[#71717B]">Branch:</dt>
                            <dd className="inline-flex items-center gap-1 font-mono text-[#27272A]">
                              <GitBranch className="h-3 w-3" aria-hidden="true" />
                              {finding.branch || 'HEAD'}
                            </dd>
                          </div>
                        </dl>
                        {finding.commit_message && (
                          <p className="mt-2.5 truncate border-t border-[#F4F4F5] pt-2 text-[11px] text-[#71717B]">
                            {finding.commit_message}
                          </p>
                        )}
                      </div>
                    </div>
                  </TabsContent>

                  <TabsContent value="remediation" className="space-y-4">
                    <div className="rounded-2xl border border-[#FECACA] bg-[#FEF2F2]/60 p-4">
                      <div className="flex items-center justify-between gap-2">
                        <span className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#DC2626]">
                          <ShieldAlert className="h-3.5 w-3.5 text-[#DC2626]" aria-hidden="true" />
                          Blast Radius ({finding.provider})
                        </span>
                        {finding.docs_url && (
                          <a
                            href={finding.docs_url}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 text-xs font-medium text-[#2559ED] hover:underline"
                          >
                            Provider Docs
                            <ExternalLink className="h-3 w-3" aria-hidden="true" />
                          </a>
                        )}
                      </div>
                      <p className="mt-2 text-xs leading-relaxed text-[#27272A]">
                        {finding.blast_radius}
                      </p>
                    </div>

                    <div className="rounded-2xl border border-[#E4E4E7] bg-white p-4">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-[#71717B]">
                        Recommended Rotation Steps
                      </h3>
                      <ol className="mt-2.5 list-decimal space-y-2 pl-4 text-xs leading-relaxed text-[#27272A]">
                        {finding.remediation_steps.map((step, idx) => (
                          <li key={idx}>{step}</li>
                        ))}
                      </ol>
                    </div>

                    <div className="rounded-2xl border border-[#E4E4E7] bg-white p-4">
                      <div className="flex items-center justify-between gap-2">
                        <h3 className="text-xs font-semibold uppercase tracking-wider text-[#71717B]">
                          Purge History Command (git filter-repo)
                        </h3>
                        <CopyButton
                          content={filterRepoCommand}
                          aria-label="Copy git filter-repo command"
                          className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-[#E4E4E7] bg-[#FAFAFA] px-3 py-1 text-xs font-medium text-[#09090B] transition-colors hover:border-[#09090B]/40"
                        >
                          <CopyButtonIcon
                            icon={<Copy className="h-3.5 w-3.5 text-[#71717B]" aria-hidden="true" />}
                            copiedIcon={<Check className="h-3.5 w-3.5 text-[#16A34A]" aria-hidden="true" />}
                          />
                          <span>Copy</span>
                        </CopyButton>
                      </div>
                      <pre className="mt-2.5 overflow-x-auto rounded-xl bg-[#09090B] p-3.5 font-mono text-xs text-[#4CC6EB]">
                        {filterRepoCommand}
                      </pre>
                      <p className="mt-2 text-[11px] text-[#71717B]">
                        Warning: Coordinate with your team before force-pushing rewritten Git history. Rotate the exposed credential first.
                      </p>
                    </div>

                    <div className="rounded-2xl border border-[#E4E4E7] bg-white p-4">
                      <h3 className="text-xs font-semibold uppercase tracking-wider text-[#71717B]">
                        Review Status &amp; Suppression (Triage)
                      </h3>
                      <p className="mt-1 text-[11px] leading-relaxed text-[#71717B]">
                        Record your decision for this finding: mark rotated secrets as Resolved, or suppress harmless test/placeholder matches as False Positives.
                      </p>
                      <label htmlFor="triage-reason-input" className="mt-2 block text-xs text-[#71717B]">
                        Audit note (optional)
                      </label>
                      <input
                        id="triage-reason-input"
                        type="text"
                        value={reason}
                        onChange={(e) => setReason(e.target.value)}
                        placeholder="e.g., Rotated key in Vault #482 or test fixture"
                        className="mt-1.5 w-full rounded-xl border border-[#E4E4E7] bg-[#FAFAFA] px-3.5 py-2 text-xs text-[#09090B] placeholder-[#71717B] focus:border-[#2559ED] focus:bg-white focus:outline-none"
                      />

                      <div className="mt-3 flex flex-wrap gap-2">
                        <Button
                          type="button"
                          disabled={isBusy}
                          tapScale={scale.press}
                          onClick={() =>
                            void onUpdateTriage(
                              finding.id,
                              'RESOLVED',
                              false,
                              reason.trim() || 'Credential rotated and verified',
                            )
                          }
                          className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-[#BBF7D0] bg-[#F0FDF4] px-3.5 py-2 text-xs font-semibold text-[#15803D] transition-colors hover:bg-[#DCFCE7] disabled:opacity-50"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                          Mark Resolved
                        </Button>

                        <Button
                          type="button"
                          disabled={isBusy}
                          tapScale={scale.press}
                          onClick={() =>
                            void onUpdateTriage(
                              finding.id,
                              'FALSE_POSITIVE',
                              true,
                              reason.trim() || 'Suppressed as false positive',
                            )
                          }
                          className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-[#E4E4E7] bg-[#FAFAFA] px-3.5 py-2 text-xs font-medium text-[#27272A] transition-colors hover:border-[#09090B]/40 disabled:opacity-50"
                        >
                          <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                          False Positive + Suppress Fingerprint
                        </Button>

                        {finding.triage_state !== 'OPEN' && (
                          <Button
                            type="button"
                            disabled={isBusy}
                            tapScale={scale.press}
                            onClick={() =>
                              void onUpdateTriage(
                                finding.id,
                                'OPEN',
                                true,
                                reason.trim() || undefined,
                              )
                            }
                            className="inline-flex cursor-pointer items-center rounded-full border border-[#E4E4E7] bg-white px-3.5 py-2 text-xs font-medium text-[#71717B] transition-colors hover:text-[#09090B] disabled:opacity-50"
                          >
                            Reopen
                          </Button>
                        )}
                      </div>
                    </div>
                  </TabsContent>
                </TabsContents>
              </div>
            </Tabs>
          </motion.aside>
        </div>
      )}
    </AnimatePresence>
  );
}
