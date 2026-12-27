'use client';

import { useEffect, useState, type ReactNode } from 'react';
import {
  Activity,
  BarChart3,
  CheckSquare,
  Code2,
  Lock,
  Menu,
  RotateCcw,
  ScrollText,
  ShieldAlert,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { useVeriGateStore, type ViewId } from '@/lib/verigate-client/store';
import { BrassGateLogo, FocusTrapDialog, InlineErrorBanner } from './primitives';
import { SdkModal } from './SdkModal';

const NAV_ITEMS: { id: ViewId; label: string; keyHint: string; icon: 'shield' | 'queue' | 'policy' | 'audit' | 'bench' }[] = [
  { id: 'interception', label: 'Interception', keyHint: '1', icon: 'shield' },
  { id: 'approvals', label: 'Approval Queue', keyHint: '2', icon: 'queue' },
  { id: 'policies', label: 'Policy Studio', keyHint: '3', icon: 'policy' },
  { id: 'audit', label: 'Audit Ledger', keyHint: '4', icon: 'audit' },
  { id: 'benchmark', label: 'Benchmark Lab', keyHint: '5', icon: 'bench' },
];

function NavIcon({ kind }: { kind: (typeof NAV_ITEMS)[number]['icon'] }) {
  if (kind === 'shield') return <ShieldAlert size={15} strokeWidth={1.5} />;
  if (kind === 'queue') return <CheckSquare size={15} strokeWidth={1.5} />;
  if (kind === 'policy') return <SlidersHorizontal size={15} strokeWidth={1.5} />;
  if (kind === 'audit') return <ScrollText size={15} strokeWidth={1.5} />;
  return <BarChart3 size={15} strokeWidth={1.5} />;
}

export function AppShell({ children }: { children: ReactNode }) {
  const {
    state,
    pendingApprovalCount,
    fastPathAvgMs,
    setActiveView,
    resetDemo,
    refreshHealth,
  } = useVeriGateStore();

  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [sdkOpen, setSdkOpen] = useState(false);
  const [resetConfirmOpen, setResetConfirmOpen] = useState(false);
  const [resetting, setResetting] = useState(false);

  // Global keyboard navigation: 1-5 switch views (ignored inside inputs/textareas/selects)
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      ) {
        return;
      }
      if (sdkOpen || resetConfirmOpen) return;

      const idx = ['1', '2', '3', '4', '5'].indexOf(e.key);
      if (idx !== -1 && NAV_ITEMS[idx]) {
        e.preventDefault();
        setActiveView(NAV_ITEMS[idx].id);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [resetConfirmOpen, sdkOpen, setActiveView]);

  async function handleConfirmReset() {
    setResetting(true);
    try {
      await resetDemo();
      setResetConfirmOpen(false);
    } finally {
      setResetting(false);
    }
  }

  const sidebarContent = (
    <div className="flex flex-col h-full bg-panel">
      {/* Brand header */}
      <div className="h-[44px] px-4 border-b border-border-default flex items-center justify-between shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <BrassGateLogo />
          <span className="text-sm font-semibold tracking-tight text-text-primary truncate">
            VeriGate
          </span>
        </div>
        <button
          type="button"
          onClick={() => setMobileNavOpen(false)}
          aria-label="Close navigation menu"
          className="lg:hidden p-1 text-text-secondary hover:text-text-primary border border-border-default rounded-md cursor-pointer"
        >
          <X size={15} strokeWidth={1.5} />
        </button>
      </div>

      {/* Navigation */}
      <nav className="flex-1 py-2 overflow-y-auto vg-scroll" aria-label="Primary navigation">
        <div className="px-3 pb-1.5 pt-2 text-[10px] font-mono uppercase tracking-widest text-text-muted">
          Control Plane
        </div>
        <ul className="space-y-0.5">
          {NAV_ITEMS.map((item) => {
            const active = state.activeView === item.id;
            return (
              <li key={item.id}>
                <button
                  type="button"
                  onClick={() => {
                    setActiveView(item.id);
                    setMobileNavOpen(false);
                  }}
                  aria-current={active ? 'page' : undefined}
                  className={`relative w-full min-h-[40px] sm:min-h-0 h-[36px] px-3.5 flex items-center justify-between gap-2 text-[13px] cursor-pointer ${
                    active
                      ? 'bg-surface text-text-primary font-medium'
                      : 'text-text-secondary hover:text-text-primary hover:bg-surface/60'
                  }`}
                >
                  {active && (
                    <span
                      className="absolute left-0 top-0 bottom-0 w-[2px] bg-brass"
                      aria-hidden="true"
                    />
                  )}
                  <span className="flex items-center gap-2.5 min-w-0">
                    <NavIcon kind={item.icon} />
                    <span className="truncate">{item.label}</span>
                  </span>
                  <span className="flex items-center gap-1.5 shrink-0">
                    {item.id === 'approvals' && pendingApprovalCount > 0 ? (
                      <span className="px-1.5 py-0.5 text-[10px] font-mono tabular-nums rounded-sm border border-escalate-border bg-escalate-fill text-escalate-text leading-none">
                        {pendingApprovalCount}
                      </span>
                    ) : (
                      <span className="hidden lg:inline font-mono text-[10px] text-text-muted tabular-nums">
                        {item.keyHint}
                      </span>
                    )}
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      </nav>

      {/* Footer actions */}
      <div className="p-2.5 border-t border-border-default space-y-1.5 shrink-0">
        <button
          type="button"
          onClick={() => {
            setSdkOpen(true);
            setMobileNavOpen(false);
          }}
          className="w-full h-[34px] px-3 flex items-center gap-2 text-xs font-medium rounded-md border border-border-default bg-surface text-text-primary hover:border-border-strong cursor-pointer"
        >
          <Code2 size={15} strokeWidth={1.5} />
          <span>SDK &amp; MCP Connect</span>
        </button>
        <button
          type="button"
          onClick={() => {
            setResetConfirmOpen(true);
            setMobileNavOpen(false);
          }}
          className="w-full h-[32px] px-3 flex items-center gap-2 text-xs rounded-md border border-transparent text-text-muted hover:text-text-primary hover:border-border-default hover:bg-surface cursor-pointer"
        >
          <RotateCcw size={15} strokeWidth={1.5} />
          <span>Reset Demo</span>
        </button>
      </div>
    </div>
  );

  const chainIntact = state.chainStatus?.intact;
  const judgeConfigured = state.health?.geminiConfigured;

  return (
    <div className="min-h-screen lg:h-screen lg:overflow-hidden bg-canvas text-text-primary flex">
      {/* Desktop fixed 224px left rail */}
      <aside className="hidden lg:flex lg:flex-col lg:w-[224px] lg:fixed lg:inset-y-0 lg:left-0 border-r border-border-default z-30">
        {sidebarContent}
      </aside>

      {/* Mobile slide-over drawer */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-50 lg:hidden flex bg-[#0A0A0C]/80"
          role="dialog"
          aria-modal="true"
          aria-label="Navigation menu"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) setMobileNavOpen(false);
          }}
        >
          <div className="w-[240px] max-w-[85vw] h-full border-r border-border-default">
            {sidebarContent}
          </div>
        </div>
      )}

      {/* Main area */}
      <div className="flex-1 flex flex-col min-w-0 min-h-0 lg:h-screen lg:overflow-hidden lg:pl-[224px]">
        {/* Top 44px telemetry strip */}
        <header className="sticky top-0 z-20 h-[44px] bg-panel border-b border-border-default px-3 lg:px-4 flex items-center justify-between gap-3 shrink-0 overflow-x-auto vg-scroll">
          <div className="flex items-center gap-2.5 min-w-0 shrink-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden min-w-[40px] min-h-[40px] flex items-center justify-center border border-border-default rounded-md text-text-secondary hover:text-text-primary cursor-pointer"
            >
              <Menu size={15} strokeWidth={1.5} />
            </button>
            <div className="flex items-center gap-1.5 lg:hidden">
              <BrassGateLogo />
              <span className="text-xs font-semibold text-text-primary">VeriGate</span>
            </div>
            <div className="hidden sm:flex items-center gap-1.5 text-[11px] font-mono tracking-wider uppercase whitespace-nowrap">
              {state.health?.ready ? (
                <>
                  <span className="inline-block w-1.5 h-1.5 rounded-full bg-approve-text" aria-hidden="true" />
                  <span className="text-text-primary">ENGINE READY</span>
                </>
              ) : state.health && !state.health.ready ? (
                <>
                  <span className="inline-block w-1.5 h-1.5 rounded-full bg-block-text" aria-hidden="true" />
                  <span className="text-block-text" title={state.health.permitSecretError}>
                    MISCONFIGURED
                  </span>
                </>
              ) : state.healthError ? (
                <button
                  type="button"
                  onClick={() => void refreshHealth()}
                  className="inline-flex items-center gap-1.5 text-block-text hover:underline cursor-pointer"
                  title={`${state.healthError.code}: ${state.healthError.message}`}
                >
                  <span className="inline-block w-1.5 h-1.5 rounded-full bg-block-text" aria-hidden="true" />
                  <span>OFFLINE · RETRY</span>
                </button>
              ) : (
                <>
                  <span className="inline-block w-1.5 h-1.5 rounded-full bg-text-muted" aria-hidden="true" />
                  <span className="text-text-muted">CONNECTING</span>
                </>
              )}
            </div>
            {state.emergencyLockdown && (
              <button
                type="button"
                onClick={() => setActiveView('policies')}
                className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-sm border border-[#6E1E2B] bg-[#2A0E14] text-[#FB7185] font-mono text-[10px] font-semibold tracking-wider uppercase whitespace-nowrap hover:border-[#FB7185] cursor-pointer"
                title="Global Emergency Read-Only Kill Switch is active. Click to manage in Policy Studio."
              >
                <ShieldAlert size={13} strokeWidth={1.5} />
                <span>LOCKDOWN · READ-ONLY</span>
              </button>
            )}
          </div>

          <div className="flex items-center divide-x divide-border-default shrink-0 font-mono text-[10px] sm:text-[11px] tracking-wider uppercase">
            <div className="hidden sm:flex px-3 items-center gap-1.5 whitespace-nowrap">
              <Activity size={14} strokeWidth={1.5} className="text-text-muted" />
              <span className="text-text-muted hidden md:inline">FAST-PATH AVG</span>
              <span className="tabular-nums text-text-primary">
                {fastPathAvgMs !== null ? `${fastPathAvgMs.toFixed(2)}ms` : '—'}
              </span>
            </div>

            <div className="px-2 sm:px-3 flex items-center gap-1.5 whitespace-nowrap">
              {chainIntact === true ? (
                <>
                  <Lock size={14} strokeWidth={1.5} className="text-brass" />
                  <span className="text-text-primary">CHAIN INTACT</span>
                </>
              ) : chainIntact === false ? (
                <>
                  <Lock size={14} strokeWidth={1.5} className="text-block-text" />
                  <span className="text-block-text">CHAIN BROKEN</span>
                </>
              ) : (
                <>
                  <Lock size={14} strokeWidth={1.5} className="text-text-muted" />
                  <span className="text-text-muted">VERIFYING</span>
                </>
              )}
            </div>

            <div className="pl-2 sm:pl-3 flex items-center gap-1.5 whitespace-nowrap">
              <span className="text-text-muted hidden md:inline">JUDGE</span>
              <span
                className={
                  judgeConfigured ? 'text-approve-text' : 'text-text-secondary'
                }
              >
                {judgeConfigured ? 'GEMINI' : 'DETERMINISTIC'}
              </span>
            </div>
          </div>
        </header>

        {/* Body */}
        <main
          className={`flex-1 min-w-0 min-h-0 ${
            state.activeView === 'interception'
              ? 'lg:overflow-hidden'
              : 'lg:overflow-y-auto vg-scroll'
          }`}
        >
          {!state.hydrated ? (
            <div className="p-6 space-y-4">
              {state.seedError ? (
                <InlineErrorBanner
                  code={state.seedError.code}
                  message={state.seedError.message}
                  onRetry={() => void resetDemo()}
                />
              ) : (
                <div className="space-y-3" aria-busy="true" aria-label="Loading control plane">
                  <div className="h-8 w-64 bg-surface border border-border-default rounded-md" />
                  <div className="grid grid-cols-1 lg:grid-cols-12 gap-px bg-border-default border border-border-default">
                    <div className="lg:col-span-5 h-72 bg-panel" />
                    <div className="lg:col-span-7 h-72 bg-panel" />
                  </div>
                </div>
              )}
            </div>
          ) : (
            children
          )}
        </main>
      </div>

      <SdkModal open={sdkOpen} onClose={() => setSdkOpen(false)} />

      <FocusTrapDialog
        open={resetConfirmOpen}
        onClose={() => setResetConfirmOpen(false)}
        title="Reset Demo Workspace"
        subtitle="Clear local browser state and re-seed from GET /api/seed"
        widthClass="max-w-md"
      >
        <div className="space-y-4">
          <p className="text-xs text-text-secondary leading-relaxed">
            This clears locally stored policies, session taints, refund ledger events, approvals, and audit log entries in this browser, then regenerates the 5-block signed seed chain and 2 pending escalations from the server.
          </p>
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setResetConfirmOpen(false)}
              className="px-3 py-1.5 text-xs font-medium rounded-md border border-border-default bg-surface text-text-secondary hover:text-text-primary cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={resetting}
              onClick={() => void handleConfirmReset()}
              className="px-3 py-1.5 text-xs font-medium rounded-md bg-cta-bg text-cta-text hover:bg-cta-hover disabled:opacity-50 cursor-pointer"
            >
              {resetting ? 'Resetting…' : 'Confirm Reset'}
            </button>
          </div>
        </div>
      </FocusTrapDialog>
    </div>
  );
}
