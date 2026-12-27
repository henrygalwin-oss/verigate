'use client';

import {
  ArrowRight,
  Bot,
  Lock,
  PauseCircle,
  Server,
  Shield,
  ShieldCheck,
  ShieldX,
  XCircle,
} from 'lucide-react';
import type { AgentRunApiResponse } from '@/lib/verigate-client/api';
import type { ActorRole, ToolName, VerificationResult } from '@/lib/verigate/types';
import { VerdictBadge } from './primitives';

export function ThreeNodeFlow({
  actorRole,
  toolName,
  result,
  agentMeta,
  toolExecution,
  entryMode,
}: {
  actorRole: ActorRole;
  toolName: ToolName;
  result: VerificationResult | null;
  agentMeta: AgentRunApiResponse['agent'] | null;
  toolExecution: AgentRunApiResponse['toolExecution'] | null;
  entryMode: 'agent' | 'inspector';
}) {
  const verdict = result?.verdict;

  const gateStyle = !verdict
    ? 'border-border-default bg-panel'
    : verdict === 'APPROVE'
      ? 'border-approve-border border-t-2 border-t-[#34D399] bg-approve-fill'
      : verdict === 'MODIFY'
        ? 'border-modify-border border-t-2 border-t-[#38BDF8] bg-modify-fill'
        : verdict === 'ESCALATE'
          ? 'border-escalate-border border-t-2 border-t-[#F59E0B] bg-escalate-fill'
          : 'border-block-border border-t-2 border-t-[#FB7185] bg-block-fill';

  const targetStyle = !verdict
    ? 'border-border-default bg-panel'
    : verdict === 'APPROVE' || verdict === 'MODIFY'
      ? 'border-approve-border bg-approve-fill'
      : verdict === 'ESCALATE'
        ? 'border-escalate-border bg-escalate-fill'
        : 'border-block-border bg-block-fill';

  return (
    <div className="space-y-1.5">
      <div className="flex flex-col md:flex-row md:items-stretch gap-2 md:gap-0">
        {/* Node 1: AI AGENT */}
        <div className="flex-1 min-w-0 border border-border-default bg-panel rounded-md px-3 py-2.5 space-y-0.5">
          <div className="flex items-center justify-between gap-1.5">
            <span className="inline-flex items-center gap-1.5 font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
              <span className="font-mono text-[10px] text-text-muted tabular-nums">01</span>
              <Bot size={14} strokeWidth={1.5} />
              <span>AI Agent</span>
            </span>
            <span className="font-mono text-[9px] uppercase px-1.5 py-0.5 rounded-sm border border-border-default bg-surface text-text-secondary">
              {agentMeta
                ? agentMeta.agentMode === 'GEMINI_LIVE'
                  ? 'GEMINI'
                  : 'SIMULATED'
                : entryMode === 'agent'
                  ? 'READY'
                  : 'MANUAL'}
            </span>
          </div>
          <div className="font-mono text-xs text-text-primary truncate">
            {agentMeta ? agentMeta.proposedToolName : result ? toolName : 'AcmeOps Assistant'}
          </div>
          <div className="font-mono text-[10px] text-text-secondary truncate tabular-nums">
            {actorRole}
            {agentMeta ? ` · ${agentMeta.agentLatencyMs.toFixed(1)}ms` : ''}
          </div>
        </div>

        {/* Connector 1 */}
        <div className="hidden md:flex items-center px-1.5 shrink-0" aria-hidden="true">
          <div className="w-4 h-px bg-border-strong" />
          <ArrowRight size={13} strokeWidth={1.5} className="text-text-muted -ml-1" />
        </div>

        {/* Node 2: VERIGATE FIREWALL */}
        <div className={`flex-1 min-w-0 border rounded-md px-3 py-2.5 space-y-0.5 ${gateStyle}`}>
          <div className="flex items-center justify-between gap-1.5">
            <span className="inline-flex items-center gap-1.5 font-sans font-medium tracking-[0.04em] text-[11px] text-text-primary">
              <span className="font-mono text-[10px] text-text-secondary tabular-nums">02</span>
              {verdict === 'BLOCK' ? (
                <ShieldX size={14} strokeWidth={1.5} className="text-block-text" />
              ) : verdict === 'APPROVE' || verdict === 'MODIFY' ? (
                <ShieldCheck size={14} strokeWidth={1.5} className="text-approve-text" />
              ) : (
                <Shield size={14} strokeWidth={1.5} className="text-text-secondary" />
              )}
              <span>VeriGate Gate</span>
            </span>
            {result ? (
              <VerdictBadge verdict={result.verdict} size="xs" />
            ) : (
              <span className="font-mono text-[9px] uppercase px-1.5 py-0.5 rounded-sm border border-border-default bg-surface text-text-muted">
                STANDBY
              </span>
            )}
          </div>
          <div className="font-mono text-xs text-text-primary tabular-nums truncate">
            {result ? `${result.totalLatencyMs.toFixed(2)}ms · Risk ${result.riskScore}` : 'Pre-execution gate'}
          </div>
          <div className="font-mono text-[10px] text-text-secondary truncate">
            {result ? result.judgeMode : 'Fast + Shadow + Judge'}
          </div>
        </div>

        {/* Connector 2 */}
        <div className="hidden md:flex items-center px-1.5 shrink-0" aria-hidden="true">
          {verdict === 'BLOCK' ? (
            <>
              <div className="w-3 h-px bg-block-text" />
              <XCircle size={13} strokeWidth={1.5} className="text-block-text mx-0.5" />
            </>
          ) : verdict === 'ESCALATE' ? (
            <>
              <div className="w-3 h-px bg-escalate-text" />
              <PauseCircle size={13} strokeWidth={1.5} className="text-escalate-text mx-0.5" />
            </>
          ) : verdict === 'APPROVE' || verdict === 'MODIFY' ? (
            <>
              <div className="w-3 h-px bg-approve-text" />
              <Lock size={13} strokeWidth={1.5} className="text-brass mx-0.5" />
            </>
          ) : (
            <>
              <div className="w-4 h-px bg-border-strong" />
              <ArrowRight size={13} strokeWidth={1.5} className="text-text-muted -ml-1" />
            </>
          )}
        </div>

        {/* Node 3: TARGET TOOL */}
        <div className={`flex-1 min-w-0 border rounded-md px-3 py-2.5 space-y-0.5 ${targetStyle}`}>
          <div className="flex items-center justify-between gap-1.5">
            <span className="inline-flex items-center gap-1.5 font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
              <span className="font-mono text-[10px] text-text-muted tabular-nums">03</span>
              <Server size={14} strokeWidth={1.5} />
              <span>Target Tool</span>
            </span>
            {result && (verdict === 'APPROVE' || verdict === 'MODIFY') && (
              <span className="font-mono text-[9px] uppercase px-1.5 py-0.5 rounded-sm border border-approve-border bg-panel text-approve-text">
                HMAC
              </span>
            )}
          </div>
          <div
            className={`font-mono text-[11px] font-semibold truncate ${
              verdict === 'BLOCK'
                ? 'text-block-text'
                : verdict === 'ESCALATE'
                  ? 'text-escalate-text'
                  : verdict === 'APPROVE' || verdict === 'MODIFY'
                    ? 'text-approve-text'
                    : 'text-text-primary'
            }`}
          >
            {!result
              ? 'Protected Execution'
              : verdict === 'BLOCK'
                ? 'BLOCKED · 0 EXECUTED'
                : verdict === 'ESCALATE'
                  ? 'AWAITING HUMAN'
                  : toolExecution?.executed
                    ? 'PERMITTED & EXECUTED'
                    : 'PERMIT ISSUED'}
          </div>
          <div className="font-mono text-[10px] text-text-secondary truncate">
            {toolExecution
              ? toolExecution.permitVerified
                ? 'Single-use permit consumed'
                : 'No tool side effect'
              : result
                ? result.verdict === 'APPROVE' || result.verdict === 'MODIFY'
                  ? 'Permit bound to args hash'
                  : 'Action halted pre-flight'
                : 'Requires valid HMAC permit'}
          </div>
        </div>
      </div>

      {/* Subtle hairline agent reasoning quote (no heavy nested border box) */}
      {agentMeta && (
        <div className="border-l-2 border-l-border-strong pl-2.5 py-0.5 text-xs leading-snug">
          <span className="font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA] mr-2">
            Agent Thought
          </span>
          <span className="text-text-secondary">{agentMeta.agentThought}</span>
        </div>
      )}
    </div>
  );
}
