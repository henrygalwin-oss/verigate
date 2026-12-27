'use client';

import { useMemo, useState } from 'react';
import { CheckCircle2, KeyRound, ShieldAlert, XCircle } from 'lucide-react';
import { useVeriGateStore } from '@/lib/verigate-client/store';
import type { ApprovalRequest, ExecutionPermit } from '@/lib/verigate/types';
import {
  formatRelativeAge,
  formatShortHash,
  InlineErrorBanner,
  RiskBar,
  VerdictBadge,
} from './primitives';

function statusBadgeStyle(status: ApprovalRequest['status']): string {
  if (status === 'PENDING') {
    return 'text-escalate-text bg-escalate-fill border-escalate-border';
  }
  if (status === 'APPROVED') {
    return 'text-approve-text bg-approve-fill border-approve-border';
  }
  return 'text-block-text bg-block-fill border-block-border';
}

export function ApprovalQueueView() {
  const {
    state,
    decideApproval,
    setSelectedApprovalId,
    resetDemo,
  } = useVeriGateStore();

  const [inFlightId, setInFlightId] = useState<string | null>(null);
  const [issuedPermits, setIssuedPermits] = useState<Record<string, ExecutionPermit>>({});
  const [decisionError, setDecisionError] = useState<{ code: string; message: string; status?: number } | null>(null);

  const orderedItems = useMemo(() => {
    const pending = state.approvalRequests.filter((a) => a.status === 'PENDING');
    const resolved = state.approvalRequests.filter((a) => a.status !== 'PENDING');
    return [...pending, ...resolved];
  }, [state.approvalRequests]);

  const selected = useMemo(() => {
    if (state.selectedApprovalId) {
      const found = orderedItems.find((a) => a.id === state.selectedApprovalId);
      if (found) return found;
    }
    return orderedItems[0] ?? null;
  }, [orderedItems, state.selectedApprovalId]);

  async function handleDecision(item: ApprovalRequest, decision: 'APPROVE_ONCE' | 'REJECT') {
    setInFlightId(item.id);
    setDecisionError(null);
    try {
      const res = await decideApproval(item, decision);
      if (res.permit) {
        setIssuedPermits((prev) => ({ ...prev, [item.id]: res.permit! }));
      }
    } catch (err) {
      const e = err as { code?: string; message?: string; status?: number };
      setDecisionError({
        code: e.code ?? 'APPROVAL_ERROR',
        message: e.message ?? 'Failed to record approval decision.',
        status: e.status,
      });
    } finally {
      setInFlightId(null);
    }
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 min-h-[calc(100vh-44px)]">
      {/* Left master list */}
      <aside className="lg:col-span-4 bg-panel border-b lg:border-b-0 lg:border-r border-border-default flex flex-col min-w-0">
        <div className="px-4 py-3 border-b border-border-default">
          <h1 className="text-[20px] font-semibold tracking-tight text-text-primary leading-tight">
            Approval Queue
          </h1>
          <p className="text-xs text-text-secondary mt-0.5">
            Escalated calls awaiting explicit human sign-off (OWASP ASI09 defense).
          </p>
        </div>

        <div className="divide-y divide-border-subtle overflow-y-auto vg-scroll flex-1">
          {orderedItems.length === 0 ? (
            <div className="p-6 text-xs text-text-muted">No escalation tickets recorded.</div>
          ) : (
            orderedItems.map((item) => {
              const active = selected?.id === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setSelectedApprovalId(item.id);
                    setDecisionError(null);
                  }}
                  className={`w-full text-left px-4 py-3 border-l-2 cursor-pointer ${
                    active
                      ? 'bg-surface border-l-text-primary'
                      : 'bg-panel border-l-transparent hover:bg-surface/60'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs text-text-primary font-medium truncate">
                      {item.request.toolName}
                    </span>
                    <span
                      className={`px-1.5 py-0.5 text-[10px] font-mono rounded-sm border uppercase ${statusBadgeStyle(
                        item.status
                      )}`}
                    >
                      {item.status}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2 mt-1.5 text-[11px] font-mono text-text-muted tabular-nums">
                    <span>{item.request.actorRole}</span>
                    <span>Risk {item.riskScore} · {formatRelativeAge(item.createdAt)}</span>
                  </div>
                </button>
              );
            })
          )}
        </div>
      </aside>

      {/* Right detail pane */}
      <section className="lg:col-span-8 bg-canvas p-4 lg:p-5 space-y-4 min-w-0">
        {!selected ? (
          <div className="border border-border-default bg-panel rounded-md p-8 text-center text-xs text-text-muted">
            Select an escalation ticket to review.
          </div>
        ) : (
          <div className="space-y-4">
            {/* Header */}
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border-default pb-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-[20px] font-semibold tracking-tight text-text-primary font-mono leading-tight">
                    {selected.request.toolName}
                  </h2>
                  <span
                    className={`px-1.5 py-0.5 text-[10px] font-mono rounded-sm border uppercase ${statusBadgeStyle(
                      selected.status
                    )}`}
                  >
                    {selected.status}
                  </span>
                  {selected.owaspTag !== 'NONE' && (
                    <span className="px-1.5 py-0.5 text-[10px] font-mono rounded-sm border border-border-strong bg-surface text-text-primary">
                      {selected.owaspTag}
                    </span>
                  )}
                </div>
                <div className="text-[11px] font-mono text-text-muted tabular-nums">
                  Ticket {formatShortHash(selected.id)} · Session {selected.request.sessionId} · Role{' '}
                  {selected.request.actorRole}
                </div>
              </div>
              <RiskBar
                score={selected.riskScore}
                verdict={selected.status === 'REJECTED' ? 'BLOCK' : selected.status === 'APPROVED' ? 'APPROVE' : 'ESCALATE'}
              />
            </div>

            {/* ASI09 Side-by-side comparison (hairline structural dividers) */}
            <div className="grid grid-cols-1 xl:grid-cols-2 gap-0 border-b border-border-default pb-4">
              <div className="xl:pr-5 pb-4 xl:pb-0 space-y-2.5 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
                    Original User Objective
                  </span>
                  <span className="px-1.5 py-0.5 text-[10px] font-mono rounded-sm border border-approve-border bg-approve-fill text-approve-text">
                    TRUSTED_USER
                  </span>
                </div>
                <p className="text-xs text-text-primary leading-relaxed border-l-2 border-l-approve-text pl-3 py-1">
                  {selected.request.userObjective}
                </p>

                {selected.request.untrustedContext && (
                  <div className="space-y-1.5 pt-2 border-t border-border-subtle">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[10px] uppercase tracking-wider text-text-secondary">
                        Retrieved External Context
                      </span>
                      <span className="px-1.5 py-0.5 text-[10px] font-mono rounded-sm border border-escalate-border bg-escalate-fill text-escalate-text">
                        UNTRUSTED_DATA
                      </span>
                    </div>
                    <pre className="text-[11px] font-mono text-text-secondary border-l-2 border-l-escalate-text border-dashed pl-3 py-1 whitespace-pre-wrap break-words">
                      {selected.request.untrustedContext}
                    </pre>
                  </div>
                )}
              </div>

              <div className="xl:pl-5 xl:border-l border-t xl:border-t-0 border-border-default pt-4 xl:pt-0 space-y-2.5 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
                    Proposed Call &amp; Blast Radius
                  </span>
                  <VerdictBadge verdict="ESCALATE" size="xs" />
                </div>

                <pre className="text-[11px] font-mono text-text-primary bg-panel border border-border-default rounded-sm p-2.5 overflow-x-auto vg-scroll">
                  <code>{JSON.stringify(selected.proposedArgs, null, 2)}</code>
                </pre>

                <div className="grid grid-cols-3 divide-x divide-border-subtle pt-2 border-t border-border-subtle">
                  <div className="pr-3">
                    <div className="font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
                      Rows Affected
                    </div>
                    <div className="font-mono text-xs tabular-nums text-text-primary mt-0.5">
                      {selected.shadowImpact.rowsAffected}
                      {selected.shadowImpact.tableSize ? `/${selected.shadowImpact.tableSize}` : ''}
                    </div>
                  </div>
                  <div className="px-3">
                    <div className="font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
                      Exposure
                    </div>
                    <div className="font-mono text-xs tabular-nums text-text-primary mt-0.5">
                      ${selected.shadowImpact.financialExposureUsd.toFixed(2)}
                    </div>
                  </div>
                  <div className="pl-3 min-w-0">
                    <div className="font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
                      Reversibility
                    </div>
                    <div className="font-mono text-xs text-text-primary mt-0.5 truncate">
                      {selected.shadowImpact.reversibility}
                    </div>
                  </div>
                </div>
                <p className="text-xs text-text-secondary">{selected.shadowImpact.summary}</p>
              </div>
            </div>

            {/* Violated policies */}
            {selected.violatedPolicies.length > 0 && (
              <div className="space-y-1.5 border-b border-border-subtle pb-3">
                <div className="flex items-center gap-1.5 text-[10px] font-mono uppercase tracking-wider text-text-secondary">
                  <ShieldAlert size={13} strokeWidth={1.5} />
                  <span>Escalation Reason</span>
                </div>
                {selected.violatedPolicies.map((v) => (
                  <div
                    key={v.id}
                    className="text-xs border-l-2 border-l-escalate-text pl-3 py-0.5"
                  >
                    <span className="font-mono font-semibold text-text-primary mr-2">{v.id}</span>
                    <span className="text-text-secondary">{v.reason}</span>
                  </div>
                ))}
              </div>
            )}

            {decisionError && (
              <InlineErrorBanner
                code={decisionError.code}
                message={
                  decisionError.status === 403
                    ? `${decisionError.message} Reset the demo to regenerate valid signed tickets.`
                    : decisionError.message
                }
                onRetry={decisionError.status === 403 ? () => void resetDemo() : undefined}
                retryLabel="Reset Demo"
              />
            )}

            {/* Decision controls */}
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                disabled={
                  selected.status !== 'PENDING' ||
                  inFlightId === selected.id ||
                  state.tamperSimulationActive
                }
                onClick={() => void handleDecision(selected, 'APPROVE_ONCE')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#0C211A] border border-[#164635] text-[#34D399] hover:bg-[#102E24] disabled:opacity-40 cursor-pointer"
              >
                <CheckCircle2 size={15} strokeWidth={1.5} />
                <span>
                  {inFlightId === selected.id ? 'Processing…' : 'Approve Once & Mint Permit'}
                </span>
              </button>

              <button
                type="button"
                disabled={
                  selected.status !== 'PENDING' ||
                  inFlightId === selected.id ||
                  state.tamperSimulationActive
                }
                onClick={() => void handleDecision(selected, 'REJECT')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md border border-block-border bg-block-fill text-block-text hover:border-block-text disabled:opacity-40 cursor-pointer"
              >
                <XCircle size={15} strokeWidth={1.5} />
                <span>Reject &amp; Log Violation</span>
              </button>
            </div>

            {issuedPermits[selected.id] && (
              <div className="border border-brass bg-surface rounded-md p-3.5 space-y-2">
                <div className="flex items-center gap-2 font-mono text-xs uppercase text-text-primary">
                  <KeyRound size={15} strokeWidth={1.5} className="text-brass" />
                  <span>Single-Use Permit Minted</span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 font-mono text-[11px] tabular-nums">
                  <div className="bg-panel border border-border-default rounded-sm px-2.5 py-1.5 truncate">
                    <div className="text-[10px] text-text-muted uppercase">Permit ID</div>
                    <div className="text-text-primary truncate">{formatShortHash(issuedPermits[selected.id].permitId)}</div>
                  </div>
                  <div className="bg-panel border border-border-default rounded-sm px-2.5 py-1.5 truncate">
                    <div className="text-[10px] text-text-muted uppercase">Args Hash</div>
                    <div className="text-text-primary truncate">{formatShortHash(issuedPermits[selected.id].argsHash)}</div>
                  </div>
                  <div className="bg-panel border border-border-default rounded-sm px-2.5 py-1.5 truncate">
                    <div className="text-[10px] text-text-muted uppercase">Signature</div>
                    <div className="text-text-primary truncate">{formatShortHash(issuedPermits[selected.id].signature)}</div>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
