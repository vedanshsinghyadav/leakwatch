import { useEffect, useState } from 'react';
import {
  Root as Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogOverlay,
  DialogPortal,
  DialogTitle,
} from '@animate-ui/react/primitives/radix-ui/dialog';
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
import { ease, spring, useTempoTransition } from '@animate-ui/react/utils/motion';
import { AlertCircle, Check, Copy, Download, ShieldCheck, Terminal, X } from 'lucide-react';
import { ApiError, fetchPreCommitHookText, getPreCommitHookUrl } from '../api/client';

interface HookGeneratorDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

export function HookGeneratorDialog({ open, onOpenChange }: HookGeneratorDialogProps) {
  const [format, setFormat] = useState<'sh' | 'yaml'>('sh');
  const [scriptText, setScriptText] = useState('');
  const [yamlText, setYamlText] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const dialogEnter = useTempoTransition(spring.dialog);
  const dialogExit = useTempoTransition({ duration: 0.16, ease: ease.away });
  const overlayEnter = useTempoTransition({ duration: 0.2, ease: ease.soft });
  const highlightTransition = useTempoTransition(spring.highlight);
  const tabTransition = useTempoTransition({ duration: 0.18, ease: ease.out });

  useEffect(() => {
    if (!open) return;
    let active = true;
    const loadHooks = async () => {
      setLoading(true);
      setError(null);
      try {
        const [sh, yaml] = await Promise.all([
          fetchPreCommitHookText('sh'),
          fetchPreCommitHookText('yaml'),
        ]);
        if (!active) return;
        setScriptText(sh);
        setYamlText(yaml);
      } catch (err) {
        if (!active) return;
        setError(
          err instanceof ApiError
            ? err.detail
            : 'Unable to load standalone pre-commit hook templates.',
        );
      } finally {
        if (active) setLoading(false);
      }
    };
    void loadHooks();
    return () => {
      active = false;
    };
  }, [open]);

  const currentContent = format === 'sh' ? scriptText : yamlText;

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
          className="fixed inset-0 z-50 m-auto h-fit max-h-[90vh] w-[calc(100%-2rem)] max-w-3xl overflow-y-auto rounded-3xl border border-[#E4E4E7] bg-white p-6 shadow-2xl"
        >
          <div className="flex items-start justify-between gap-4">
            <div>
              <DialogTitle className="flex items-center gap-2 text-lg font-semibold tracking-tight text-[#09090B]">
                <ShieldCheck className="h-5 w-5 text-[#16A34A]" aria-hidden="true" />
                Standalone Pre-Commit Hook Generator
              </DialogTitle>
              <DialogDescription className="mt-1 text-xs text-[#71717B]">
                Zero-dependency Python 3 hook that blocks secret commits locally before they enter Git history.
              </DialogDescription>
            </div>
            <DialogClose
              aria-label="Close hook generator dialog"
              className="flex h-9 w-9 cursor-pointer items-center justify-center rounded-full border border-[#E4E4E7] bg-[#FAFAFA] text-[#52525C] transition-colors hover:border-[#09090B]/40 hover:text-[#09090B]"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </DialogClose>
          </div>

          <div className="mt-4 rounded-2xl border border-[#E4E4E7] bg-[#FAFAFA] p-4 text-xs text-[#27272A]">
            <div className="flex items-center gap-2 font-semibold text-[#09090B]">
              <Terminal className="h-3.5 w-3.5 text-[#2559ED]" aria-hidden="true" />
              Quick Install inside any Git repository
            </div>
            <pre className="mt-2.5 overflow-x-auto rounded-xl bg-[#09090B] px-3.5 py-2.5 font-mono text-[11px] text-[#4CC6EB]">
              curl -sSfL {`${window.location.origin}/api/v1/hooks/pre-commit?format=sh`} -o .git/hooks/pre-commit &amp;&amp; chmod +x .git/hooks/pre-commit
            </pre>
          </div>

          {error && (
            <div
              role="alert"
              className="mt-4 flex items-start gap-2 rounded-2xl border border-[#FECACA] bg-[#FEF2F2] px-3.5 py-2.5 text-xs text-[#DC2626]"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#DC2626]" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          <Tabs
            value={format}
            onValueChange={(val) => setFormat(val === 'yaml' ? 'yaml' : 'sh')}
            className="mt-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="inline-flex rounded-full border border-[#E4E4E7] bg-[#FAFAFA] p-1">
                <TabsHighlight
                  transition={highlightTransition}
                  className="rounded-full bg-[#09090B]"
                >
                  <TabsList className="inline-flex gap-1">
                    <TabsHighlightItem value="sh">
                      <TabsTrigger
                        type="button"
                        value="sh"
                        className="relative z-10 cursor-pointer rounded-full px-3.5 py-1.5 font-mono text-xs text-[#52525C] transition-colors data-[state=active]:bg-[#09090B] data-[state=active]:text-white"
                      >
                        leakwatch-pre-commit.py
                      </TabsTrigger>
                    </TabsHighlightItem>
                    <TabsHighlightItem value="yaml">
                      <TabsTrigger
                        type="button"
                        value="yaml"
                        className="relative z-10 cursor-pointer rounded-full px-3.5 py-1.5 font-mono text-xs text-[#52525C] transition-colors data-[state=active]:bg-[#09090B] data-[state=active]:text-white"
                      >
                        .pre-commit-config.yaml
                      </TabsTrigger>
                    </TabsHighlightItem>
                  </TabsList>
                </TabsHighlight>
              </div>

              <div className="flex items-center gap-2">
                <CopyButton
                  content={currentContent}
                  disabled={!currentContent}
                  aria-label="Copy hook file contents"
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-[#E4E4E7] bg-[#FAFAFA] px-3.5 py-1.5 text-xs font-medium text-[#09090B] transition-colors hover:border-[#09090B]/40 disabled:opacity-50"
                >
                  <CopyButtonIcon
                    icon={<Copy className="h-3.5 w-3.5 text-[#71717B]" aria-hidden="true" />}
                    copiedIcon={<Check className="h-3.5 w-3.5 text-[#16A34A]" aria-hidden="true" />}
                  />
                  <span>Copy</span>
                </CopyButton>

                <a
                  href={getPreCommitHookUrl(format)}
                  download
                  className="inline-flex items-center gap-1.5 rounded-full bg-[#09090B] px-4 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-[#18181B]"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  Download
                </a>
              </div>
            </div>

            <TabsContents transition={tabTransition} className="mt-3">
              <TabsContent value="sh">
                <pre className="max-h-72 overflow-auto rounded-2xl bg-[#09090B] p-4 font-mono text-[11px] leading-relaxed text-[#E4E4E7]">
                  {loading ? 'Loading standalone Python pre-commit script...' : scriptText}
                </pre>
              </TabsContent>
              <TabsContent value="yaml">
                <pre className="max-h-72 overflow-auto rounded-2xl bg-[#09090B] p-4 font-mono text-[11px] leading-relaxed text-[#E4E4E7]">
                  {loading ? 'Loading .pre-commit-config.yaml...' : yamlText}
                </pre>
              </TabsContent>
            </TabsContents>
          </Tabs>
        </DialogContent>
      </DialogPortal>
    </Dialog>
  );
}
