import { useRef, useState } from 'react';
import {
  AnimatePresence,
  motion,
  useMotionTemplate,
  useMotionValue,
  useScroll,
  useSpring,
  useTransform,
} from 'motion/react';
import {
  CursorContainer,
  CursorFollow,
  CursorProvider,
} from '@animate-ui/react/primitives/cursor';
import { Effect, Effects } from '@animate-ui/react/primitives/effects/effect';
import { Magnetic } from '@animate-ui/react/primitives/effects/magnetic';
import { Tilt, TiltContent } from '@animate-ui/react/primitives/effects/tilt';
import {
  ScrollProgress,
  ScrollProgressProvider,
} from '@animate-ui/react/primitives/scroll-progress';
import { CountingNumber } from '@animate-ui/react/primitives/texts/counting-number';
import {
  ease,
  useShouldReduceMotion,
  useTempoTransition,
} from '@animate-ui/react/utils/motion';
import {
  ArrowRight,
  ArrowUp,
  Check,
  ChevronLeft,
  ChevronRight,
  Code2,
  Cpu,
  Flame,
  FolderGit2,
  Ghost,
  GitBranch,
  GitCommitHorizontal,
  KeyRound,
  Lock,
  Minus,
  Play,
  Plus,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { PillButton } from '../components/PillButton';

interface LandingPageProps {
  onOpenAuditor: () => void;
  onLaunchDemoAndOpen: () => void;
  isLaunchingDemo: boolean;
  rulesCount?: number;
}

const IMPACT_SLIDES = [
  {
    metric: '30+',
    label: 'Provider & Secret Signatures',
    detail:
      'High-precision rules spanning AWS IAM, GitHub PATs, Stripe live keys, Google/Gemini, Slack, RSA/SSH private keys, DB URIs, and .env secrets.',
  },
  {
    metric: '3-Stage',
    label: 'Regex + Entropy + AST Context',
    detail:
      'Python AST inspection, Shannon entropy scoring, and path/placeholder heuristics eliminate test-mock noise and lockfile spam.',
  },
  {
    metric: '0',
    label: 'Plaintext Secrets Stored',
    detail:
      'Every credential is masked before persistence. SQLite stores only a 24-char SHA-256 fingerprint, redacted diff, and metadata.',
  },
];

const CAPABILITIES = [
  {
    title: 'HEAD-First Snapshot',
    tagline: 'Immune to Truncation',
    description:
      'Independently scans HEAD and every live branch tip so credentials introduced thousands of commits ago are never missed by depth caps.',
  },
  {
    title: 'Zombie Secret Lifecycle',
    tagline: 'Commit-to-Deletion',
    description:
      'Correlates additions and removals across Git history to catch credentials deleted in later commits that still survive in .git objects.',
  },
  {
    title: 'AST & Context Scoring',
    tagline: 'Zero Regex Spam',
    description:
      'Distinguishes os.getenv lookups, docstrings, and test fixtures from hardcoded production credentials using AST and entropy scoring.',
  },
  {
    title: 'Remediation & Hooks',
    tagline: 'Purge & Prevent',
    description:
      'Generates exact git filter-repo commands, provider rotation steps, JSON/HTML reports, and a standalone Python pre-commit hook.',
  },
];

const PROCESS_STEPS = [
  {
    step: 'Step 01',
    title: 'Target local repositories or public GitHub repos',
    description:
      'Point LeakWatch at any local repo path on disk, browse public repositories via the GitHub Org/User Repo Picker, or launch the seeded 6-commit demo repo.',
  },
  {
    step: 'Step 02',
    title: 'Correlate HEAD snapshots with full commit history',
    description:
      'An async Git engine walks commit diffs, runs 30+ provider detectors with Shannon entropy + AST context filtering, and classifies ACTIVE vs. ZOMBIE leaks.',
  },
  {
    step: 'Step 03',
    title: 'Inspect, triage, export, and block future leaks',
    description:
      'Review masked diffs in the inspector drawer, copy git filter-repo purge commands, suppress false positives by fingerprint, and install the standalone pre-commit hook.',
  },
];

const FAQS = [
  {
    q: 'What is a "Zombie Secret" in Git history?',
    a: 'When a developer commits an API key or .env file and later deletes it with git rm or a new commit, it disappears from HEAD—but remains permanently readable inside past Git commits. LeakWatch correlates add/remove history to flag these zombie exposures.',
  },
  {
    q: 'Does LeakWatch send discovered keys to AWS, Stripe, or GitHub?',
    a: 'No. LeakWatch is strictly passive. It never tests or validates discovered credentials against third-party live APIs, and never runs destructive git history rewrites automatically.',
  },
  {
    q: 'Are raw secrets stored in the local database or reports?',
    a: 'Never. Secrets are masked in memory immediately upon detection (e.g. ghp_************a9f2). SQLite, WebSocket telemetry, and JSON/HTML exports store only the masked preview and a 24-character SHA-256 fingerprint.',
  },
  {
    q: 'How does the GitHub Repo Picker work without leaking tokens?',
    a: 'Entering an organization or username fetches public repositories via GitHub REST API so you pick the exact repo to audit. Any optional PAT you supply is held in memory for that scan only and scrubbed from errors and logs.',
  },
  {
    q: 'Does the pre-commit hook require the LeakWatch server running?',
    a: 'No. The downloadable leakwatch-pre-commit.py script is 100% standalone Python 3 standard library code with LeakWatch’s rules and Shannon entropy baked in, so it blocks staged leaks offline.',
  },
];

function SectionPill({ label, dark = false }: { label: string; dark?: boolean }) {
  return (
    <span
      className={`inline-flex items-center gap-2 rounded-full px-3.5 py-1.5 text-xs font-medium tracking-tight ${
        dark
          ? 'border border-white/25 bg-white/15 text-white backdrop-blur-md'
          : 'border border-[#E4E4E7] bg-white text-[#27272A] shadow-[0_2px_10px_rgba(9,9,11,0.05)]'
      }`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${dark ? 'bg-[#4CC6EB]' : 'bg-[#09090B]'}`}
        aria-hidden="true"
      />
      {label}
    </span>
  );
}

export function LandingPage({
  onOpenAuditor,
  onLaunchDemoAndOpen,
  isLaunchingDemo,
  rulesCount = 30,
}: LandingPageProps) {
  const [impactIdx, setImpactIdx] = useState(0);
  const [processIdx, setProcessIdx] = useState(0);
  const [openFaq, setOpenFaq] = useState<number | null>(0);
  const reduce = useShouldReduceMotion();
  const panelTransition = useTempoTransition({ duration: 0.22, ease: ease.out });

  // Scroll-linked animations
  const heroRef = useRef<HTMLElement | null>(null);
  const showcaseRef = useRef<HTMLElement | null>(null);
  const ctaRef = useRef<HTMLElement | null>(null);

  const { scrollYProgress: heroScroll } = useScroll({
    target: heroRef,
    offset: ['start start', 'end start'],
  });
  const heroRingRotate = useTransform(heroScroll, [0, 1], [0, 48]);
  const heroRingScale = useTransform(heroScroll, [0, 1], [1, 1.08]);

  const { scrollYProgress: showcaseScroll } = useScroll({
    target: showcaseRef,
    offset: ['start end', 'center center'],
  });
  const showcaseRotateX = useTransform(showcaseScroll, [0, 1], [6, 0]);
  const showcaseScale = useTransform(showcaseScroll, [0, 1], [0.96, 1]);
  const showcaseY = useTransform(showcaseScroll, [0, 1], [28, 0]);

  const { scrollYProgress: ctaScroll } = useScroll({
    target: ctaRef,
    offset: ['start end', 'end start'],
  });
  const ctaRingRotate = useTransform(ctaScroll, [0, 1], [-20, 35]);

  // Cursor-reactive radial spotlight for Hero & Dark AST card
  const heroMouseX = useMotionValue(50);
  const heroMouseY = useMotionValue(35);
  const heroSmoothX = useSpring(heroMouseX, { stiffness: 180, damping: 28 });
  const heroSmoothY = useSpring(heroMouseY, { stiffness: 180, damping: 28 });
  const heroSpotlight = useMotionTemplate`radial-gradient(520px circle at ${heroSmoothX}% ${heroSmoothY}%, rgba(37, 89, 237, 0.085), rgba(76, 198, 235, 0.04) 40%, transparent 72%)`;

  const astMouseX = useMotionValue(50);
  const astMouseY = useMotionValue(50);
  const astSmoothX = useSpring(astMouseX, { stiffness: 200, damping: 28 });
  const astSmoothY = useSpring(astMouseY, { stiffness: 200, damping: 28 });
  const astSpotlight = useMotionTemplate`radial-gradient(420px circle at ${astSmoothX}% ${astSmoothY}%, rgba(76, 198, 235, 0.16), rgba(37, 89, 237, 0.08) 45%, transparent 75%)`;

  const handleTrackPercent = (
    e: React.MouseEvent<HTMLElement>,
    mx: typeof heroMouseX,
    my: typeof heroMouseY,
  ) => {
    if (reduce) return;
    const rect = e.currentTarget.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    mx.set(((e.clientX - rect.left) / rect.width) * 100);
    my.set(((e.clientY - rect.top) / rect.height) * 100);
  };

  const currentImpact = IMPACT_SLIDES[impactIdx] ?? IMPACT_SLIDES[0]!;
  const currentStep = PROCESS_STEPS[processIdx] ?? PROCESS_STEPS[0]!;

  return (
    <ScrollProgressProvider global transition={{ stiffness: 240, damping: 32 }}>
      <div id="top" className="min-h-screen bg-[#F4F4F5] px-2 pb-4 pt-2 text-[#09090B]">
        {/* Global Top Scroll Progress Indicator */}
        {!reduce && (
          <div className="pointer-events-none fixed inset-x-0 top-0 z-50 h-[3px] bg-transparent">
            <ScrollProgress
              mode="scaleX"
              className="h-full w-full bg-gradient-to-r from-[#2559ED] via-[#4CC6EB] to-[#C7B5F8]"
            />
          </div>
        )}

        <div className="mx-auto max-w-[1424px] space-y-4 sm:space-y-5">
          {/* Floating Pill Navbar */}
          <header className="sticky top-2 z-40 mx-auto flex h-20 max-w-[1424px] items-center justify-between gap-4 px-3 sm:px-6">
            <a
              href="#top"
              className="inline-flex items-center gap-2.5 rounded-full border border-[#E4E4E7]/80 bg-white/85 px-3.5 py-1.5 shadow-xs backdrop-blur-md transition-colors hover:border-[#09090B]/30"
            >
              <span className="flex h-8 w-8 items-center justify-center rounded-xl bg-[#09090B] text-white">
                <Shield className="h-4 w-4" aria-hidden="true" />
              </span>
              <span className="text-[15px] font-bold tracking-tight text-[#09090B]">
                LeakWatch
              </span>
            </a>

            <nav
              aria-label="Primary sections"
              className="hidden items-center gap-1 rounded-full border border-[#E4E4E7] bg-white/95 px-2 py-1.5 shadow-[0_6px_24px_-8px_rgba(9,9,11,0.1)] backdrop-blur-md md:flex"
            >
              {[
                { href: '#problem', label: 'Problem' },
                { href: '#detection', label: 'Detection' },
                { href: '#process', label: 'Process' },
                { href: '#faqs', label: 'FAQs' },
              ].map((item) => (
                <a
                  key={item.href}
                  href={item.href}
                  className="group rounded-full px-4 py-1.5 text-sm font-medium text-[#27272A] transition-colors hover:bg-[#F4F4F5] hover:text-[#09090B]"
                >
                  <span className="lw-btn-slide">
                    <span className="lw-btn-slide-inner">
                      <span>{item.label}</span>
                      <span aria-hidden="true">{item.label}</span>
                    </span>
                  </span>
                </a>
              ))}
            </nav>

            <Magnetic strength={0.18} range={80} disableOnTouch>
              <PillButton
                type="button"
                variant="dark"
                size="md"
                onClick={onOpenAuditor}
                iconRight={<ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />}
              >
                Open Auditor
              </PillButton>
            </Magnetic>
          </header>

          {/* 1. Hero Bento Card (with cursor spotlight + scroll-linked watermark ring) */}
          <section
            ref={heroRef}
            onMouseMove={(e) => handleTrackPercent(e, heroMouseX, heroMouseY)}
            aria-label="Hero"
            className="lw-dot-grid relative overflow-hidden rounded-[28px] border border-[#E4E4E7] bg-white px-6 py-16 sm:px-12 sm:py-24"
          >
            {/* Cursor-reactive subtle cobalt/cyan glow */}
            {!reduce && (
              <motion.div
                aria-hidden="true"
                className="pointer-events-none absolute inset-0"
                style={{ background: heroSpotlight }}
              />
            )}

            {/* Scroll-linked rotating watermark ring */}
            <motion.div
              aria-hidden="true"
              style={
                reduce
                  ? undefined
                  : { rotate: heroRingRotate, scale: heroRingScale }
              }
              className="pointer-events-none absolute left-1/2 top-10 h-64 w-64 -translate-x-1/2 rounded-full border-[22px] border-[#F4F4F5]/90 opacity-90"
            />

            <div className="relative mx-auto flex max-w-[980px] flex-col items-center text-center">
              <SectionPill label="Passive Git OSINT" />

              {/* Main H1 visible immediately on first paint */}
              <h1 className="mt-7 text-4xl font-medium leading-[1.06] tracking-[-0.035em] text-[#27272A] sm:text-6xl lg:text-[80px]">
                <span className="inline-flex flex-wrap items-center justify-center gap-x-3.5 gap-y-2">
                  <span>Uncover</span>
                  <motion.span
                    whileHover={reduce ? undefined : { scale: 1.06, rotate: -2 }}
                    transition={{ type: 'spring', stiffness: 400, damping: 24 }}
                    className="inline-flex items-center gap-1.5 rounded-full border border-[#E4E4E7] bg-[#FAFAFA] px-4 py-1.5 align-middle font-mono text-lg font-semibold text-[#2559ED] shadow-xs sm:text-2xl"
                  >
                    <GitCommitHorizontal className="h-5 w-5 sm:h-6 sm:w-6" aria-hidden="true" />
                    .git
                  </motion.span>
                  <span>secrets</span>
                </span>
                <br />
                <span className="inline-flex flex-wrap items-center justify-center gap-x-3.5 gap-y-2">
                  <span>before</span>
                  <motion.span
                    whileHover={reduce ? undefined : { scale: 1.06, rotate: 2 }}
                    transition={{ type: 'spring', stiffness: 400, damping: 24 }}
                    className="inline-flex h-11 items-center gap-1.5 rounded-full bg-gradient-to-br from-[#06093A] via-[#2559ED] to-[#4CC6EB] px-4 align-middle font-mono text-base font-semibold text-white shadow-md sm:h-14 sm:px-5 sm:text-xl"
                  >
                    <KeyRound className="h-4 w-4 sm:h-5 sm:w-5" aria-hidden="true" />
                    AKIA*
                  </motion.span>
                  <span>leaks spread</span>
                </span>
              </h1>

              {/* Staggered entrance for subcopy + CTAs */}
              <Effects
                delay={60}
                holdDelay={90}
                slide={{ direction: 'up', offset: 14 }}
                fade
                blur={{ initialBlur: 2 }}
                className="flex flex-col items-center"
              >
                <p className="mt-6 max-w-xl text-base leading-relaxed text-[#71717B] sm:text-lg">
                  Audit local Git histories and public GitHub repositories for active and deleted
                  &ldquo;zombie&rdquo; credentials using AST context, Shannon entropy, and zero-plaintext masking.
                </p>

                <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
                  <Magnetic strength={0.18} range={90} disableOnTouch>
                    <PillButton
                      type="button"
                      variant="light"
                      size="lg"
                      disabled={isLaunchingDemo}
                      onClick={onLaunchDemoAndOpen}
                      iconLeft={<Play className="h-4 w-4 fill-current text-[#2559ED]" aria-hidden="true" />}
                    >
                      {isLaunchingDemo ? 'Starting Demo...' : 'Run Live Demo'}
                    </PillButton>
                  </Magnetic>
                  <Magnetic strength={0.22} range={100} disableOnTouch>
                    <PillButton
                      type="button"
                      variant="dark"
                      size="lg"
                      onClick={onOpenAuditor}
                      iconRight={<ArrowRight className="h-4 w-4" aria-hidden="true" />}
                    >
                      Open Auditor Workspace
                    </PillButton>
                  </Magnetic>
                </div>
              </Effects>
            </div>
          </section>

          {/* 2. Product Showcase Card (Scroll-linked 3D lift + interactive cursor badge) */}
          <section
            ref={showcaseRef}
            aria-label="Auditor workspace preview"
            className="lw-mesh-showcase relative overflow-hidden rounded-[28px] px-4 pt-12 pb-8 sm:px-10 sm:pt-16 sm:pb-12"
          >
            <div className="mx-auto max-w-[1140px]">
              {/* Stacked translucent depth tabs */}
              <div className="mx-auto hidden h-5 w-[86%] rounded-t-3xl bg-white/15 backdrop-blur-sm sm:block" />
              <div className="mx-auto hidden h-5 w-[93%] rounded-t-3xl bg-white/25 backdrop-blur-sm sm:block" />

              <CursorProvider>
                <CursorContainer className="relative">
                  <CursorFollow
                    side="bottom"
                    sideOffset={14}
                    align="start"
                    transition={{ stiffness: 420, damping: 32 }}
                    className="hidden items-center gap-1.5 rounded-full border border-[#E4E4E7] bg-[#09090B]/95 px-3 py-1.5 text-[11px] font-medium text-white shadow-xl backdrop-blur-md lg:inline-flex"
                  >
                    <span className="h-1.5 w-1.5 rounded-full bg-[#4CC6EB]" aria-hidden="true" />
                    Interactive Preview · Launch Workload
                  </CursorFollow>

                  <motion.div
                    style={
                      reduce
                        ? undefined
                        : {
                            transformPerspective: 1200,
                            rotateX: showcaseRotateX,
                            scale: showcaseScale,
                            y: showcaseY,
                          }
                    }
                    className="overflow-hidden rounded-[24px] border border-white/30 bg-white shadow-[0_32px_80px_-20px_rgba(6,9,58,0.65)]"
                  >
                    <div className="grid grid-cols-1 lg:grid-cols-[235px_1fr]">
                      {/* Dark #09090B Sidebar Preview */}
                      <div className="hidden flex-col justify-between bg-[#09090B] p-5 text-white lg:flex">
                        <div>
                          <div className="flex items-center gap-2.5">
                            <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-[#2559ED]">
                              <Shield className="h-4 w-4 text-white" aria-hidden="true" />
                            </span>
                            <span className="text-sm font-bold tracking-tight">LeakWatch</span>
                          </div>
                          <p className="mt-6 text-[10px] font-semibold uppercase tracking-wider text-[#71717B]">
                            Workspace
                          </p>
                          <ul className="mt-2 space-y-1 text-xs">
                            <li className="flex items-center gap-2 rounded-lg bg-white/10 px-3 py-2 font-medium text-white">
                              <ShieldAlert className="h-3.5 w-3.5 text-[#4CC6EB]" aria-hidden="true" />
                              Audit Console
                            </li>
                            <li className="flex items-center gap-2 rounded-lg px-3 py-2 text-[#A1A1AB]">
                              <FolderGit2 className="h-3.5 w-3.5" aria-hidden="true" />
                              Local Repositories
                            </li>
                            <li className="flex items-center gap-2 rounded-lg px-3 py-2 text-[#A1A1AB]">
                              <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
                              GitHub Repo Picker
                            </li>
                            <li className="flex items-center gap-2 rounded-lg px-3 py-2 text-[#A1A1AB]">
                              <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
                              Pre-Commit Hook
                            </li>
                          </ul>
                        </div>

                        <div className="rounded-xl border border-[#27272A] bg-[#18181B] p-3">
                          <div className="font-mono text-[10px] text-[#4CC6EB]">PASSIVE MODE</div>
                          <p className="mt-1 text-[11px] leading-relaxed text-[#A1A1AB]">
                            Zero unmasked keys persisted. Ready for local or public GitHub audits.
                          </p>
                        </div>
                      </div>

                      {/* Main White Workspace Preview */}
                      <div className="bg-[#FAFAFA] p-5 sm:p-7">
                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <div>
                            <div className="text-xs font-medium text-[#71717B]">Audit Overview</div>
                            <h2 className="text-xl font-semibold tracking-tight text-[#09090B] sm:text-2xl">
                              leakwatch-demo{' '}
                              <span className="font-mono text-xs font-normal text-[#71717B]">
                                · main
                              </span>
                            </h2>
                          </div>

                          <PillButton
                            type="button"
                            variant="dark"
                            size="sm"
                            onClick={onOpenAuditor}
                            iconRight={<ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />}
                          >
                            Open Live Workload
                          </PillButton>
                        </div>

                        {/* Preview KPI Row with scroll-triggered CountingNumber */}
                        <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-3">
                          <div className="rounded-2xl border border-[#E4E4E7] bg-white p-4">
                            <div className="flex items-center gap-2 text-xs text-[#71717B]">
                              <Flame className="h-3.5 w-3.5 text-[#DC2626]" aria-hidden="true" />
                              Active in HEAD
                            </div>
                            <div className="mt-2 flex items-baseline gap-2">
                              <CountingNumber
                                number={3}
                                inView
                                inViewOnce
                                className="font-mono text-2xl font-bold tabular-nums text-[#09090B]"
                              />
                              <span className="rounded-full bg-[#FEF2F2] px-2 py-0.5 text-[10px] font-semibold text-[#DC2626]">
                                CRITICAL
                              </span>
                            </div>
                          </div>

                          <div className="rounded-2xl border border-[#E4E4E7] bg-white p-4">
                            <div className="flex items-center gap-2 text-xs text-[#71717B]">
                              <Ghost className="h-3.5 w-3.5 text-[#D97706]" aria-hidden="true" />
                              Zombie Secrets
                            </div>
                            <div className="mt-2 flex items-baseline gap-2">
                              <CountingNumber
                                number={3}
                                inView
                                inViewOnce
                                className="font-mono text-2xl font-bold tabular-nums text-[#09090B]"
                              />
                              <span className="rounded-full bg-[#FFFBEB] px-2 py-0.5 text-[10px] font-semibold text-[#B45309]">
                                IN HISTORY
                              </span>
                            </div>
                          </div>

                          <div className="rounded-2xl border border-[#E4E4E7] bg-white p-4">
                            <div className="flex items-center gap-2 text-xs text-[#71717B]">
                              <ShieldCheck className="h-3.5 w-3.5 text-[#2559ED]" aria-hidden="true" />
                              Rules Engine
                            </div>
                            <div className="mt-2 flex items-baseline gap-2">
                              <CountingNumber
                                number={rulesCount}
                                inView
                                inViewOnce
                                className="font-mono text-2xl font-bold tabular-nums text-[#09090B]"
                              />
                              <span className="rounded-full bg-[#EFF6FF] px-2 py-0.5 text-[10px] font-semibold text-[#2559ED]">
                                + AST FILTER
                              </span>
                            </div>
                          </div>
                        </div>

                        {/* Preview Chart + Tilt Interactive Sandbox Tile */}
                        <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-[1.5fr_1fr]">
                          <div className="rounded-2xl border border-[#E4E4E7] bg-white p-4">
                            <div className="flex items-center justify-between">
                              <span className="text-xs font-semibold text-[#27272A]">
                                Commit Leak Lifecycle
                              </span>
                              <span className="font-mono text-[11px] text-[#71717B]">
                                Introduced vs Removed
                              </span>
                            </div>
                            <div className="mt-4 flex h-28 items-end justify-between gap-2 px-2">
                              {[
                                { sha: 'e58750f', up: 0, down: 0 },
                                { sha: '534a3ba', up: 65, down: 0 },
                                { sha: '9c13cc4', up: 70, down: 0 },
                                { sha: '66a664d', up: 0, down: 85 },
                                { sha: 'b458470', up: 62, down: 0 },
                                { sha: 'e62489c', up: 0, down: 0 },
                              ].map((bar, idx) => (
                                <div key={bar.sha} className="flex flex-1 flex-col items-center gap-1.5">
                                  <div className="flex h-20 w-full items-end justify-center gap-1">
                                    <motion.span
                                      initial={reduce ? false : { scaleY: 0 }}
                                      whileInView={{ scaleY: 1 }}
                                      viewport={{ once: true, amount: 0.4 }}
                                      transition={{
                                        duration: 0.45,
                                        delay: idx * 0.05,
                                        ease: [0.23, 1, 0.32, 1],
                                      }}
                                      style={{
                                        height: `${bar.up || 6}%`,
                                        opacity: bar.up ? 1 : 0.12,
                                        transformOrigin: 'bottom',
                                      }}
                                      className="w-3 rounded-t bg-[#DC2626]"
                                    />
                                    <motion.span
                                      initial={reduce ? false : { scaleY: 0 }}
                                      whileInView={{ scaleY: 1 }}
                                      viewport={{ once: true, amount: 0.4 }}
                                      transition={{
                                        duration: 0.45,
                                        delay: idx * 0.05 + 0.08,
                                        ease: [0.23, 1, 0.32, 1],
                                      }}
                                      style={{
                                        height: `${bar.down || 6}%`,
                                        opacity: bar.down ? 1 : 0.12,
                                        transformOrigin: 'bottom',
                                      }}
                                      className="w-3 rounded-t bg-[#F59E0B]"
                                    />
                                  </div>
                                  <span className="font-mono text-[10px] text-[#71717B]">
                                    {bar.sha}
                                  </span>
                                </div>
                              ))}
                            </div>
                          </div>

                          <Tilt maxTilt={5} perspective={900}>
                            <TiltContent>
                              <button
                                type="button"
                                onClick={onLaunchDemoAndOpen}
                                disabled={isLaunchingDemo}
                                className="lw-mesh-impact group flex h-full w-full cursor-pointer flex-col justify-between rounded-2xl p-5 text-left text-white shadow-lg disabled:opacity-70"
                              >
                                <span className="inline-flex w-fit items-center gap-1.5 rounded-full bg-white/15 px-2.5 py-1 text-[11px] font-medium backdrop-blur-sm">
                                  <Play className="h-3 w-3 fill-current" aria-hidden="true" />
                                  Interactive Sandbox
                                </span>
                                <div className="mt-6">
                                  <div className="text-lg font-medium leading-snug">
                                    Audit the 6-commit demo repo in one click
                                  </div>
                                  <div className="mt-2 inline-flex items-center gap-1.5 text-xs text-white/80">
                                    <span>Inspect active &amp; zombie leaks</span>
                                    <ArrowRight
                                      className="h-3.5 w-3.5 transition-transform group-hover:translate-x-1"
                                      aria-hidden="true"
                                    />
                                  </div>
                                </div>
                              </button>
                            </TiltContent>
                          </Tilt>
                        </div>
                      </div>
                    </div>
                  </motion.div>
                </CursorContainer>
              </CursorProvider>
            </div>
          </section>

          {/* 3. Problem / Why Git History Leaks */}
          <section
            id="problem"
            className="lw-dot-grid rounded-[28px] border border-[#E4E4E7] bg-white px-6 py-14 sm:px-14 sm:py-20"
          >
            <div className="mx-auto max-w-[1200px]">
              <Effect
                inView
                inViewOnce
                slide={{ direction: 'up', offset: 18 }}
                fade
                blur={{ initialBlur: 3 }}
              >
                <SectionPill label="The Problem" />
                <h2 className="mt-6 max-w-4xl text-3xl font-medium leading-[1.08] tracking-[-0.03em] text-[#09090B] sm:text-5xl lg:text-[58px]">
                  Deleting a key in a new commit never erases it from Git.
                </h2>
              </Effect>

              <div className="mt-12 grid grid-cols-1 items-center gap-10 lg:grid-cols-[1fr_1.1fr]">
                <Effect
                  inView
                  inViewOnce
                  delay={80}
                  slide={{ direction: 'up', offset: 16 }}
                  fade
                  blur={{ initialBlur: 2 }}
                >
                  <div>
                    <h3 className="text-2xl font-medium tracking-tight text-[#27272A]">
                      Built for passive OSINT &amp; real remediation
                    </h3>
                    <p className="mt-3 max-w-md text-base leading-relaxed text-[#71717B]">
                      During footprinting, attackers mine Git commit histories for deleted{' '}
                      <code className="rounded bg-[#F4F4F5] px-1.5 py-0.5 font-mono text-xs text-[#09090B]">
                        .env
                      </code>{' '}
                      files, database URIs, and cloud keys. Basic regex scanners drown teams in test
                      mocks. LeakWatch separates real exposure from noise.
                    </p>

                    <div className="mt-8 inline-flex items-center gap-4 rounded-2xl border border-[#E4E4E7] bg-[#FAFAFA] px-5 py-3.5">
                      <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#09090B] text-white">
                        <Lock className="h-5 w-5" aria-hidden="true" />
                      </div>
                      <div>
                        <div className="text-sm font-semibold text-[#09090B]">
                          100% Passive &amp; Masked Storage
                        </div>
                        <div className="text-xs text-[#71717B]">
                          No live key probing · SHA-256 fingerprints only
                        </div>
                      </div>
                    </div>
                  </div>
                </Effect>

                {/* Cursor-reactive Tilt Zombie Lifecycle Card */}
                <Tilt maxTilt={4} perspective={1000}>
                  <TiltContent>
                    <div className="relative rounded-3xl border border-[#E4E4E7] bg-[#FAFAFA] p-6 sm:p-8">
                      <Effects
                        inView
                        inViewOnce
                        holdDelay={100}
                        slide={{ direction: 'up', offset: 14 }}
                        fade
                        blur={{ initialBlur: 3 }}
                        className="space-y-3"
                      >
                        <div className="flex items-center justify-between rounded-2xl border border-[#E4E4E7] bg-white px-4 py-3.5 shadow-xs">
                          <div className="flex items-center gap-3">
                            <span className="rounded-lg bg-[#FEF2F2] p-2 text-[#DC2626]">
                              <KeyRound className="h-4 w-4" aria-hidden="true" />
                            </span>
                            <div>
                              <div className="font-mono text-xs font-semibold text-[#09090B]">
                                534a3ba · Add .env config
                              </div>
                              <div className="font-mono text-[11px] text-[#71717B]">
                                + AWS_ACCESS_KEY_ID=AKIA************U5T4
                              </div>
                            </div>
                          </div>
                          <span className="rounded-full bg-[#FEF2F2] px-2.5 py-0.5 text-[10px] font-semibold text-[#DC2626]">
                            INTRODUCED
                          </span>
                        </div>

                        <div className="flex items-center justify-between rounded-2xl border border-[#E4E4E7] bg-white px-4 py-3.5 shadow-xs">
                          <div className="flex items-center gap-3">
                            <span className="rounded-lg bg-[#F4F4F5] p-2 text-[#71717B]">
                              <Code2 className="h-4 w-4" aria-hidden="true" />
                            </span>
                            <div>
                              <div className="font-mono text-xs font-semibold text-[#09090B]">
                                66a664d · git rm .env
                              </div>
                              <div className="font-mono text-[11px] text-[#71717B]">
                                - Removed from HEAD working tree
                              </div>
                            </div>
                          </div>
                          <span className="rounded-full bg-[#F4F4F5] px-2.5 py-0.5 text-[10px] font-semibold text-[#52525C]">
                            DELETED IN HEAD
                          </span>
                        </div>

                        <div className="flex items-center justify-between rounded-2xl border border-[#FDE68A] bg-[#FFFBEB] px-4 py-3.5">
                          <div className="flex items-center gap-3">
                            <span className="rounded-lg bg-[#FEF3C7] p-2 text-[#B45309]">
                              <Ghost className="h-4 w-4" aria-hidden="true" />
                            </span>
                            <div>
                              <div className="text-xs font-semibold text-[#92400E]">
                                Still recoverable via git show 534a3ba:.env
                              </div>
                              <div className="text-[11px] text-[#B45309]">
                                Flagged as ZOMBIE with exact git filter-repo purge command
                              </div>
                            </div>
                          </div>
                          <span className="rounded-full bg-white px-2.5 py-0.5 font-mono text-[10px] font-bold text-[#B45309]">
                            ZOMBIE
                          </span>
                        </div>
                      </Effects>
                    </div>
                  </TiltContent>
                </Tilt>
              </div>
            </div>
          </section>

          {/* 4. Continuous Marquee Strip */}
          <section
            aria-label="Core capabilities ticker"
            className="lw-marquee-wrap overflow-hidden rounded-[24px] border border-[#E4E4E7] bg-white py-8"
          >
            <div className="lw-marquee-track items-center gap-10 whitespace-nowrap text-2xl font-medium tracking-tight text-[#A1A1AB] sm:text-4xl">
              {[0, 1].map((dup) => (
                <div key={dup} className="flex items-center gap-10 pr-10" aria-hidden={dup === 1}>
                  <span>{rulesCount}+ Provider Rules</span>
                  <span className="text-[#2559ED]">•</span>
                  <span>HEAD-First Snapshot</span>
                  <span className="text-[#2559ED]">•</span>
                  <span>Zombie Secret Lifecycle</span>
                  <span className="text-[#2559ED]">•</span>
                  <span>Python AST Suppression</span>
                  <span className="text-[#2559ED]">•</span>
                  <span>Standalone Pre-Commit Hook</span>
                  <span className="text-[#2559ED]">•</span>
                </div>
              ))}
            </div>
          </section>

          {/* 5. Impact Carousel + Cursor-Reactive AST Card */}
          <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* Left: Impact Mesh Gradient Carousel */}
            <Effect
              inView
              inViewOnce
              slide={{ direction: 'up', offset: 18 }}
              fade
              blur={{ initialBlur: 3 }}
            >
              <div className="lw-mesh-impact flex min-h-[420px] flex-col justify-between rounded-[28px] p-8 text-white sm:p-10">
                <div>
                  <h2 className="max-w-sm text-2xl font-medium tracking-tight text-white sm:text-3xl">
                    Precision built for real security audits
                  </h2>
                </div>

                <div className="my-8">
                  <AnimatePresence mode="wait">
                    <motion.div
                      key={impactIdx}
                      initial={{ opacity: 0, y: reduce ? 0 : 10 }}
                      animate={{ opacity: 1, y: 0, transition: panelTransition }}
                      exit={{ opacity: 0, y: reduce ? 0 : -10, transition: panelTransition }}
                    >
                      <div className="text-6xl font-medium tracking-tight text-white/95 sm:text-7xl">
                        {currentImpact.metric}
                      </div>
                      <div className="mt-3 text-lg font-medium text-white">
                        {currentImpact.label}
                      </div>
                      <p className="mt-2 max-w-md text-sm leading-relaxed text-white/80">
                        {currentImpact.detail}
                      </p>
                    </motion.div>
                  </AnimatePresence>
                </div>

                <div className="flex items-center justify-between gap-4">
                  <div className="flex flex-1 gap-1.5">
                    {IMPACT_SLIDES.map((s, idx) => (
                      <span
                        key={s.label}
                        className={`h-1 flex-1 rounded-full transition-colors ${
                          idx === impactIdx ? 'bg-white' : 'bg-white/25'
                        }`}
                      />
                    ))}
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        setImpactIdx(
                          (i) => (i - 1 + IMPACT_SLIDES.length) % IMPACT_SLIDES.length,
                        )
                      }
                      aria-label="Previous engine metric"
                      className="flex h-9 w-9 cursor-pointer items-center justify-center rounded-full border border-white/25 bg-white/10 text-white transition-colors hover:bg-white/20"
                    >
                      <ChevronLeft className="h-4 w-4" aria-hidden="true" />
                    </button>
                    <button
                      type="button"
                      onClick={() => setImpactIdx((i) => (i + 1) % IMPACT_SLIDES.length)}
                      aria-label="Next engine metric"
                      className="flex h-9 w-9 cursor-pointer items-center justify-center rounded-full border border-white/25 bg-white/10 text-white transition-colors hover:bg-white/20"
                    >
                      <ChevronRight className="h-4 w-4" aria-hidden="true" />
                    </button>
                  </div>
                </div>
              </div>
            </Effect>

            {/* Right: Dark #09090B Cursor-Spotlight + Tilt Context-Aware AST Showcase */}
            <Effect
              inView
              inViewOnce
              delay={90}
              slide={{ direction: 'up', offset: 18 }}
              fade
              blur={{ initialBlur: 3 }}
            >
              <Tilt maxTilt={3.5} perspective={1000}>
                <TiltContent>
                  <div
                    onMouseMove={(e) => handleTrackPercent(e, astMouseX, astMouseY)}
                    className="lw-dot-grid-dark relative flex min-h-[420px] flex-col justify-between overflow-hidden rounded-[28px] bg-[#09090B] p-8 text-white sm:p-10"
                  >
                    {!reduce && (
                      <motion.div
                        aria-hidden="true"
                        className="pointer-events-none absolute inset-0"
                        style={{ background: astSpotlight }}
                      />
                    )}

                    <div className="relative">
                      <SectionPill label="AST & Entropy Filter" dark />
                      <h2 className="mt-5 text-2xl font-medium tracking-tight text-white sm:text-3xl">
                        Separates real leaks from test mocks &amp; env lookups
                      </h2>
                    </div>

                    <div className="relative my-6 space-y-2.5 font-mono text-xs">
                      <div className="flex items-center justify-between gap-3 rounded-xl border border-[#27272A] bg-[#18181B]/90 px-3.5 py-2.5">
                        <code className="truncate text-[#A1A1AB]">
                          API_KEY = os.getenv(&quot;API_KEY&quot;)
                        </code>
                        <span className="shrink-0 rounded-full bg-white/10 px-2.5 py-0.5 text-[10px] font-semibold text-[#A1A1AB]">
                          IGNORED
                        </span>
                      </div>

                      <div className="flex items-center justify-between gap-3 rounded-xl border border-[#27272A] bg-[#18181B]/90 px-3.5 py-2.5">
                        <code className="truncate text-[#A1A1AB]">
                          tests/mock.py: &quot;YOUR_KEY_HERE&quot;
                        </code>
                        <span className="shrink-0 rounded-full bg-[#2559ED]/25 px-2.5 py-0.5 text-[10px] font-semibold text-[#93C5FD]">
                          LOW · TEST MOCK
                        </span>
                      </div>

                      <div className="flex items-center justify-between gap-3 rounded-xl border border-[#DC2626]/50 bg-[#DC2626]/15 px-3.5 py-2.5">
                        <code className="truncate text-white">
                          STRIPE_KEY = &quot;sk_l************98&quot;
                        </code>
                        <span className="shrink-0 rounded-full bg-[#DC2626] px-2.5 py-0.5 text-[10px] font-semibold text-white">
                          CRITICAL · ACTIVE
                        </span>
                      </div>
                    </div>

                    <div className="relative flex items-center justify-between border-t border-[#27272A] pt-4 text-xs text-[#A1A1AB]">
                      <span>Shannon Entropy H(X) + Python AST + Lockfile Skip</span>
                      <button
                        type="button"
                        onClick={onOpenAuditor}
                        className="inline-flex cursor-pointer items-center gap-1 font-medium text-white hover:text-[#4CC6EB]"
                      >
                        Try on a repo <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  </div>
                </TiltContent>
              </Tilt>
            </Effect>
          </section>

          {/* 6. Detection Engine Capabilities (Staggered scroll reveal pill rows) */}
          <section
            id="detection"
            className="rounded-[28px] border border-[#E4E4E7] bg-white px-6 py-14 sm:px-14 sm:py-20"
          >
            <div className="mx-auto max-w-[1200px]">
              <Effect
                inView
                inViewOnce
                slide={{ direction: 'up', offset: 18 }}
                fade
                blur={{ initialBlur: 3 }}
              >
                <div className="flex flex-col items-center text-center">
                  <SectionPill label="Detection Engine" />
                  <h2 className="mt-5 max-w-2xl text-3xl font-medium tracking-[-0.03em] text-[#09090B] sm:text-5xl">
                    Built to catch leaks that survive cleanup
                  </h2>

                  <div className="mt-6 flex flex-wrap items-center justify-center gap-2.5">
                    {[
                      { icon: Cpu, text: 'AST-Aware' },
                      { icon: Ghost, text: 'Zombie Tracking' },
                      { icon: ShieldCheck, text: 'Zero Plaintext' },
                    ].map((tag) => {
                      const Icon = tag.icon;
                      return (
                        <span
                          key={tag.text}
                          className="inline-flex items-center gap-1.5 rounded-full border border-[#E4E4E7] bg-[#FAFAFA] px-3.5 py-1.5 text-xs font-medium text-[#52525C]"
                        >
                          <Icon className="h-3.5 w-3.5 text-[#2559ED]" aria-hidden="true" />
                          {tag.text}
                        </span>
                      );
                    })}
                  </div>
                </div>
              </Effect>

              <Effects
                inView
                inViewOnce
                holdDelay={85}
                slide={{ direction: 'up', offset: 16 }}
                fade
                blur={{ initialBlur: 2 }}
                className="mt-12 space-y-3.5"
              >
                {CAPABILITIES.map((cap) => (
                  <div
                    key={cap.title}
                    className="grid grid-cols-1 items-center gap-3 rounded-3xl border border-[#E4E4E7] bg-white px-7 py-6 transition-all duration-200 hover:-translate-y-0.5 hover:border-[#09090B] hover:shadow-md md:grid-cols-[1.1fr_0.9fr_1.6fr] md:rounded-full md:px-9"
                  >
                    <div className="text-lg font-medium tracking-tight text-[#09090B]">
                      {cap.title}
                    </div>
                    <div className="text-sm font-medium text-[#71717B]">{cap.tagline}</div>
                    <p className="text-sm leading-relaxed text-[#52525C]">{cap.description}</p>
                  </div>
                ))}
              </Effects>
            </div>
          </section>

          {/* 7. Process Stepper Card (Mesh Gradient) */}
          <Effect
            inView
            inViewOnce
            slide={{ direction: 'up', offset: 20 }}
            fade
            blur={{ initialBlur: 4 }}
          >
            <section
              id="process"
              className="lw-mesh-process overflow-hidden rounded-[28px] px-6 py-14 text-white sm:px-14 sm:py-20"
            >
              <div className="mx-auto grid max-w-[1200px] grid-cols-1 items-center gap-10 lg:grid-cols-[0.9fr_1.1fr]">
                <div>
                  <SectionPill label="How It Works" dark />
                  <h2 className="mt-6 text-4xl font-medium leading-[1.08] tracking-[-0.03em] text-white sm:text-5xl">
                    Process is powered by precision.
                  </h2>
                  <p className="mt-4 max-w-sm text-sm leading-relaxed text-white/80">
                    Three deterministic stages from target selection to verified Git history cleanup.
                  </p>

                  <div className="mt-8 flex items-center gap-2.5">
                    <button
                      type="button"
                      onClick={() =>
                        setProcessIdx(
                          (i) => (i - 1 + PROCESS_STEPS.length) % PROCESS_STEPS.length,
                        )
                      }
                      aria-label="Previous workflow step"
                      className="flex h-10 w-10 cursor-pointer items-center justify-center rounded-full border border-white/25 bg-white/15 text-white backdrop-blur-md transition-colors hover:bg-white/25"
                    >
                      <ChevronLeft className="h-4 w-4" aria-hidden="true" />
                    </button>
                    <button
                      type="button"
                      onClick={() => setProcessIdx((i) => (i + 1) % PROCESS_STEPS.length)}
                      aria-label="Next workflow step"
                      className="flex h-10 w-10 cursor-pointer items-center justify-center rounded-full border border-white/25 bg-white/15 text-white backdrop-blur-md transition-colors hover:bg-white/25"
                    >
                      <ChevronRight className="h-4 w-4" aria-hidden="true" />
                    </button>
                    <span className="ml-2 font-mono text-xs text-white/75">
                      0{processIdx + 1} / 0{PROCESS_STEPS.length}
                    </span>
                  </div>
                </div>

                <Tilt maxTilt={3.5} perspective={1000}>
                  <TiltContent>
                    <div className="rounded-3xl border border-white/30 bg-white/85 p-7 text-[#09090B] shadow-2xl backdrop-blur-xl sm:p-9">
                      <div className="mb-6 flex gap-2">
                        {PROCESS_STEPS.map((st, idx) => (
                          <button
                            key={st.step}
                            type="button"
                            onClick={() => setProcessIdx(idx)}
                            aria-label={`Select ${st.step}`}
                            className={`h-1.5 flex-1 cursor-pointer rounded-full transition-colors ${
                              idx === processIdx ? 'bg-[#2559ED]' : 'bg-[#09090B]/15'
                            }`}
                          />
                        ))}
                      </div>

                      <AnimatePresence mode="wait">
                        <motion.div
                          key={processIdx}
                          initial={{ opacity: 0, y: reduce ? 0 : 8 }}
                          animate={{ opacity: 1, y: 0, transition: panelTransition }}
                          exit={{ opacity: 0, y: reduce ? 0 : -8, transition: panelTransition }}
                        >
                          <span className="inline-flex items-center gap-1.5 rounded-full bg-[#EFF6FF] px-3 py-1 font-mono text-xs font-semibold text-[#2559ED]">
                            <Check className="h-3.5 w-3.5" aria-hidden="true" />
                            {currentStep.step}
                          </span>

                          <h3 className="mt-4 text-2xl font-medium leading-snug tracking-tight text-[#09090B]">
                            {currentStep.title}
                          </h3>
                          <p className="mt-3 text-sm leading-relaxed text-[#52525C]">
                            {currentStep.description}
                          </p>
                        </motion.div>
                      </AnimatePresence>

                      <div className="mt-7">
                        <Magnetic strength={0.18} range={85} disableOnTouch>
                          <PillButton
                            type="button"
                            variant="dark"
                            size="md"
                            onClick={onOpenAuditor}
                            iconRight={<ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />}
                          >
                            Enter Auditor Workspace
                          </PillButton>
                        </Magnetic>
                      </div>
                    </div>
                  </TiltContent>
                </Tilt>
              </div>
            </section>
          </Effect>

          {/* 8. FAQs */}
          <section
            id="faqs"
            className="rounded-[28px] border border-[#E4E4E7] bg-white px-6 py-14 sm:px-14 sm:py-20"
          >
            <div className="mx-auto grid max-w-[1200px] grid-cols-1 gap-10 lg:grid-cols-[0.85fr_1.15fr]">
              <Effect
                inView
                inViewOnce
                slide={{ direction: 'up', offset: 18 }}
                fade
                blur={{ initialBlur: 3 }}
              >
                <div>
                  <SectionPill label="FAQs" />
                  <h2 className="mt-5 text-4xl font-medium leading-[1.08] tracking-[-0.03em] text-[#09090B] sm:text-5xl">
                    Frequently Asked Questions
                  </h2>
                  <p className="mt-4 max-w-sm text-sm leading-relaxed text-[#71717B]">
                    Everything you need to know about passive Git auditing, zombie secrets, and token safety.
                  </p>
                  <div className="mt-7">
                    <Magnetic strength={0.18} range={80} disableOnTouch>
                      <PillButton
                        type="button"
                        variant="dark"
                        size="md"
                        onClick={onOpenAuditor}
                        iconRight={<ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />}
                      >
                        Launch Auditor
                      </PillButton>
                    </Magnetic>
                  </div>
                </div>
              </Effect>

              <Effects
                inView
                inViewOnce
                holdDelay={70}
                slide={{ direction: 'up', offset: 14 }}
                fade
                blur={{ initialBlur: 2 }}
                className="space-y-3"
              >
                {FAQS.map((item, idx) => {
                  const isOpen = openFaq === idx;
                  return (
                    <div
                      key={item.q}
                      className={`border border-[#E4E4E7] bg-white transition-all ${
                        isOpen
                          ? 'rounded-3xl bg-[#FAFAFA]'
                          : 'rounded-full hover:border-[#09090B]/40'
                      }`}
                    >
                      <button
                        type="button"
                        aria-expanded={isOpen}
                        onClick={() => setOpenFaq(isOpen ? null : idx)}
                        className="flex w-full cursor-pointer items-center justify-between gap-4 px-6 py-4 text-left text-sm font-medium text-[#09090B] sm:text-base"
                      >
                        <span>{item.q}</span>
                        <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-[#F4F4F5] text-[#27272A]">
                          {isOpen ? (
                            <Minus className="h-3.5 w-3.5" aria-hidden="true" />
                          ) : (
                            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
                          )}
                        </span>
                      </button>
                      <AnimatePresence initial={false}>
                        {isOpen && (
                          <motion.div
                            initial={{ opacity: 0, height: 0 }}
                            animate={{ opacity: 1, height: 'auto', transition: panelTransition }}
                            exit={{ opacity: 0, height: 0, transition: panelTransition }}
                            className="overflow-hidden"
                          >
                            <p className="px-6 pb-5 text-sm leading-relaxed text-[#52525C]">
                              {item.a}
                            </p>
                          </motion.div>
                        )}
                      </AnimatePresence>
                    </div>
                  );
                })}
              </Effects>
            </div>
          </section>

          {/* 9. Bottom Mesh CTA Banner */}
          <section
            ref={ctaRef}
            className="lw-mesh-cta lw-dot-grid-dark relative overflow-hidden rounded-[28px] px-6 py-16 text-center text-white sm:px-12 sm:py-24"
          >
            <motion.div
              aria-hidden="true"
              style={reduce ? undefined : { rotate: ctaRingRotate }}
              className="pointer-events-none absolute left-1/2 top-10 h-60 w-60 -translate-x-1/2 rounded-full border-[22px] border-white/10"
            />
            <Effect
              inView
              inViewOnce
              slide={{ direction: 'up', offset: 20 }}
              fade
              blur={{ initialBlur: 3 }}
              className="relative mx-auto flex max-w-3xl flex-col items-center"
            >
              <SectionPill label="Get Started" dark />
              <h2 className="mt-6 text-4xl font-medium leading-[1.08] tracking-[-0.03em] text-white sm:text-6xl">
                Ready to audit your Git history for hidden leaks?
              </h2>
              <p className="mt-4 max-w-xl text-sm leading-relaxed text-white/80 sm:text-base">
                Run a local path audit, pick any public GitHub repository, or inspect the seeded demo repository right now.
              </p>
              <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
                <Magnetic strength={0.2} range={95} disableOnTouch>
                  <PillButton
                    type="button"
                    variant="light"
                    size="lg"
                    onClick={onOpenAuditor}
                    iconRight={<ArrowRight className="h-4 w-4" aria-hidden="true" />}
                  >
                    Open Auditor Workspace
                  </PillButton>
                </Magnetic>
              </div>
            </Effect>
          </section>

          {/* 10. Dark #09090B Footer */}
          <footer className="lw-dot-grid-dark rounded-[28px] bg-[#09090B] px-6 py-12 text-white sm:px-14">
            <div className="mx-auto grid max-w-[1200px] grid-cols-1 gap-8 md:grid-cols-[1.5fr_1fr_1fr]">
              <div>
                <div className="flex items-center gap-2.5">
                  <span className="flex h-8 w-8 items-center justify-center rounded-xl bg-[#2559ED] text-white">
                    <Shield className="h-4 w-4" aria-hidden="true" />
                  </span>
                  <span className="text-base font-bold tracking-tight">LeakWatch</span>
                </div>
                <p className="mt-3 max-w-sm text-xs leading-relaxed text-[#A1A1AB]">
                  Cybersecurity Project-Based Learning — Passive Git History, Zombie Secret &amp; Repo Exposure Auditor.
                </p>
              </div>

              <div>
                <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#71717B]">
                  Navigation
                </div>
                <ul className="mt-3 space-y-2 text-xs text-[#D4D4D8]">
                  <li>
                    <a href="#problem" className="hover:text-white">
                      Why Git Leaks
                    </a>
                  </li>
                  <li>
                    <a href="#detection" className="hover:text-white">
                      Detection Engine
                    </a>
                  </li>
                  <li>
                    <a href="#process" className="hover:text-white">
                      How It Works
                    </a>
                  </li>
                  <li>
                    <a href="#faqs" className="hover:text-white">
                      FAQs
                    </a>
                  </li>
                </ul>
              </div>

              <div>
                <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#71717B]">
                  Workspace
                </div>
                <ul className="mt-3 space-y-2 text-xs text-[#D4D4D8]">
                  <li>
                    <button
                      type="button"
                      onClick={onOpenAuditor}
                      className="cursor-pointer hover:text-white"
                    >
                      Open Auditor Console
                    </button>
                  </li>
                  <li>
                    <button
                      type="button"
                      onClick={onLaunchDemoAndOpen}
                      className="cursor-pointer hover:text-white"
                    >
                      Run 6-Commit Demo Repo
                    </button>
                  </li>
                </ul>
              </div>
            </div>

            <div className="mx-auto mt-10 flex max-w-[1200px] flex-wrap items-center justify-between gap-4 border-t border-[#27272A] pt-6 text-xs text-[#71717B]">
              <span>LeakWatch · Strictly passive local &amp; public-repo security auditing</span>
              <a
                href="#top"
                className="inline-flex items-center gap-1.5 text-[#D4D4D8] hover:text-white"
              >
                Back to Top <ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
              </a>
            </div>
          </footer>
        </div>
      </div>
    </ScrollProgressProvider>
  );
}
