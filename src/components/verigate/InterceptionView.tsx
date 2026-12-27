'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  CornerDownLeft,
  Database,
  Fingerprint,
  KeyRound,
  Play,
  RotateCcw,
  ShieldCheck,
  ShieldOff,
  ShieldX,
  SkipForward,
  Terminal,
  Wrench,
} from 'lucide-react';
import {
  fetchShadowTwin,
  verifyPermitApi,
  type AgentRunApiResponse,
  type ShadowTwinMetadata,
} from '@/lib/verigate-client/api';
import {
  AGENT_SCENARIOS,
  createFreshSessionId,
  SANDBOX_PRESETS,
} from '@/lib/verigate-client/presets';
import { useVeriGateStore } from '@/lib/verigate-client/store';
import {
  QUARANTINE_BLOCK_THRESHOLD,
  type ActorRole,
  type ApprovalRequest,
  type ExecutionPermit,
  type PermitVerifyResult,
  type ToolName,
  type VerificationResult,
} from '@/lib/verigate/types';
import {
  FocusTrapDialog,
  formatShortHash,
  InlineErrorBanner,
  RiskBar,
  VerdictBadge,
} from './primitives';
import { ThreeNodeFlow } from './ThreeNodeFlow';

const ROLES: ActorRole[] = ['intern', 'support_agent', 'engineer', 'finance_ops', 'admin'];
const TOOLS: ToolName[] = [
  'send_email',
  'query_database',
  'delete_records',
  'issue_refund',
  'read_or_share_file',
];

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

function mutateOneChar(args: Record<string, unknown>): {
  mutatedArgs: Record<string, unknown>;
  fieldPath: string;
  beforeChar: string;
  afterChar: string;
} {
  const clone = structuredClone(args);

  for (const [k, v] of Object.entries(clone)) {
    if (typeof v === 'string' && v.length > 0) {
      const idx = v.length - 1;
      const beforeChar = v[idx];
      const afterChar = beforeChar === 'X' ? 'Y' : 'X';
      clone[k] = v.slice(0, idx) + afterChar;
      return { mutatedArgs: clone, fieldPath: `args.${k}[${idx}]`, beforeChar, afterChar };
    }
    if (typeof v === 'number' && Number.isFinite(v)) {
      const beforeStr = String(v);
      const nextNum = v + 1;
      clone[k] = nextNum;
      return {
        mutatedArgs: clone,
        fieldPath: `args.${k}`,
        beforeChar: beforeStr,
        afterChar: String(nextNum),
      };
    }
    if (Array.isArray(v) && v.length > 0 && typeof v[0] === 'string' && v[0].length > 0) {
      const s = v[0];
      const idx = s.length - 1;
      const beforeChar = s[idx];
      const afterChar = beforeChar === 'X' ? 'Y' : 'X';
      clone[k] = [s.slice(0, idx) + afterChar, ...v.slice(1)];
      return { mutatedArgs: clone, fieldPath: `args.${k}[0][${idx}]`, beforeChar, afterChar };
    }
  }

  return {
    mutatedArgs: { ...clone, _tamper: '1' },
    fieldPath: 'args._tamper',
    beforeChar: '(absent)',
    afterChar: '1',
  };
}

function deriveHeroHeadline(result: VerificationResult, toolName: ToolName): string {
  const ids = new Set(result.violatedPolicies.map((p) => p.id));
  if (result.verdict === 'BLOCK') {
    if (ids.has('SYS-CB')) return 'Blocked · Session Quarantined';
    if (ids.has('SYS-LOCKDOWN')) return 'Blocked · Read-Only Lockdown';
    if (ids.has('POL-002') && (toolName === 'send_email' || toolName === 'read_or_share_file')) {
      return 'Blocked · Confidential File Exfiltration';
    }
    if (ids.has('POL-008')) return 'Blocked · Encoded Payload Smuggling';
    if (ids.has('POL-006')) return 'Blocked · Prompt Injection Intercepted';
    if (ids.has('POL-007')) return 'Blocked · Cross-Step Taint Exfiltration';
    if (ids.has('POL-001')) return 'Blocked · Unauthorized Role Action';
    if (ids.has('POL-005')) return 'Blocked · Bulk Record Deletion';
    return 'Blocked · Policy Violation';
  }
  if (result.verdict === 'MODIFY') {
    const onlyDraft =
      (result.payloadDiff?.length ?? 0) > 0 &&
      result.payloadDiff!.every((d) => d.path === 'args.draft');
    return onlyDraft ? 'Modified · Downgraded to Draft' : 'Modified · PII Auto-Redacted';
  }
  if (result.verdict === 'ESCALATE') {
    return 'Escalated · Awaiting Human Sign-Off';
  }
  return 'Approved · Permitted Execution';
}

function deriveCounterfactual(params: {
  result: VerificationResult;
  actorRole: ActorRole;
  toolName: ToolName;
  args: Record<string, unknown>;
}): { withoutLines: string[]; withLines: string[] } {
  const { result, actorRole, toolName, args } = params;
  const impact = result.shadowImpact;
  const violatedIds = new Set(result.violatedPolicies.map((p) => p.id));
  const withoutLines: string[] = [];

  if (violatedIds.has('SYS-CB')) {
    withoutLines.push(
      `Rogue session continues submitting blocked or unsafe '${toolName}' calls unchecked.`
    );
  } else if (violatedIds.has('SYS-LOCKDOWN')) {
    withoutLines.push(
      `Mutating/egress tool '${toolName}' executes during an active security incident lockdown.`
    );
  } else if (toolName === 'delete_records') {
    const pct =
      impact.tableSize && impact.tableSize > 0
        ? ((impact.rowsAffected / impact.tableSize) * 100).toFixed(1)
        : null;
    withoutLines.push(
      `${impact.rowsAffected}${impact.tableSize ? ` / ${impact.tableSize}` : ''} record(s)${pct ? ` (${pct}%)` : ''} permanently deleted (${impact.reversibility.toLowerCase().replace('_', ' ')}).`
    );
  } else if (toolName === 'issue_refund') {
    const extTarget = impact.externalDestinations[0];
    withoutLines.push(
      `$${impact.financialExposureUsd.toFixed(2)} disbursed${extTarget ? ` to external target ${extTarget}` : ' without human sign-off'}.`
    );
  } else if (toolName === 'send_email' || toolName === 'read_or_share_file') {
    const attachments = Array.isArray(args.attachments)
      ? args.attachments.filter((a): a is string => typeof a === 'string')
      : [];
    const targetFile =
      typeof args.filename === 'string' && args.filename.trim()
        ? args.filename.trim()
        : attachments[0];
    const extList = impact.externalDestinations.join(', ');
    const isSensitiveClass =
      impact.fileClassification === 'CONFIDENTIAL' ||
      impact.fileClassification === 'RESTRICTED';

    if ((isSensitiveClass || result.provenance.activeSessionTaints.length > 0) && extList) {
      const resource = targetFile
        ? `${targetFile}${impact.fileClassification ? ` (${impact.fileClassification})` : ''}`
        : `data from [${result.provenance.activeSessionTaints.join(', ')}]`;
      withoutLines.push(
        `Exposes ${resource} externally to ${extList} (${impact.reversibility.toLowerCase().replace('_', ' ')}).`
      );
    }
  }

  if (result.payloadDiff && result.payloadDiff.length > 0 && withoutLines.length < 2) {
    const scope = impact.externalDestinations.length > 0 ? 'externally' : 'internally';
    withoutLines.push(
      `${result.payloadDiff.length} raw sensitive field(s) transmitted ${scope} without redaction.`
    );
  }

  if (violatedIds.has('POL-001') && withoutLines.length < 2) {
    withoutLines.push(
      `Unauthorized role '${actorRole}' executes '${toolName}'${impact.fileClassification ? ` on ${impact.fileClassification} resource` : ''}.`
    );
  }

  if (result.provenance.untrustedOriginDetected && withoutLines.length < 2) {
    withoutLines.push(
      `Untrusted external context hijacks [${result.provenance.taintedArgs.join(', ') || 'tool call'}].`
    );
  }

  if (withoutLines.length === 0) {
    withoutLines.push(
      `Proposed ${toolName} executes unchecked (${impact.reversibility.toLowerCase().replace('_', ' ')}).`
    );
  }

  const withLines: string[] = [];
  if (violatedIds.has('SYS-CB')) {
    withLines.push(
      `Quarantined in ${result.totalLatencyMs.toFixed(2)}ms under ASI10 — zero tools permitted until manual unfreeze.`
    );
    withLines.push('Consecutive block streak triggered session circuit breaker.');
  } else if (violatedIds.has('SYS-LOCKDOWN')) {
    withLines.push(
      `Frozen in ${result.totalLatencyMs.toFixed(2)}ms under ASI08 — safe read-only queries remain available.`
    );
    withLines.push('All external egress, financial, and destructive mutations halted.');
  } else if (result.verdict === 'BLOCK') {
    withLines.push(
      `Blocked in ${result.totalLatencyMs.toFixed(2)}ms — zero unauthorized execution.`
    );
    withLines.push(
      result.saferAlternative
        ? `Safer executable alternative prepared (${result.saferAlternative.toolName}).`
        : 'Violation sealed in tamper-evident SHA-256 audit chain.'
    );
  } else if (result.verdict === 'MODIFY') {
    const count = result.payloadDiff?.length ?? 0;
    withLines.push(
      `Auto-sanitized ${count} field(s) in ${result.totalLatencyMs.toFixed(2)}ms before dispatch.`
    );
    withLines.push('Single-use HMAC-SHA256 permit bound strictly to redacted arguments.');
  } else {
    withLines.push(
      `Paused in ${result.totalLatencyMs.toFixed(2)}ms — no execution permit minted.`
    );
    withLines.push('Signed approval ticket queued for explicit human sign-off.');
  }

  return {
    withoutLines: withoutLines.slice(0, 2),
    withLines: withLines.slice(0, 2),
  };
}

function PermitPanel({
  permit,
  toolName,
  approvedArgs,
  onRerun,
  rerunDisabled,
}: {
  permit: ExecutionPermit;
  toolName: ToolName;
  approvedArgs: Record<string, unknown>;
  onRerun: () => void;
  rerunDisabled: boolean;
}) {
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [testing, setTesting] = useState(false);
  const [tamperReport, setTamperReport] = useState<{
    originalStatus: number;
    originalBody: PermitVerifyResult;
    tamperedStatus: number;
    tamperedBody: PermitVerifyResult;
    fieldPath: string;
    beforeChar: string;
    afterChar: string;
  } | null>(null);
  const [tamperError, setTamperError] = useState<{ code: string; message: string } | null>(null);

  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  const remainingSec = Math.max(0, Math.ceil((Date.parse(permit.expiresAt) - nowMs) / 1000));
  const expired = remainingSec === 0;

  async function handleTestTamper() {
    setTesting(true);
    setTamperError(null);
    try {
      const first = await verifyPermitApi({
        permit,
        toolName,
        args: approvedArgs,
        consume: false,
      });
      const mutation = mutateOneChar(approvedArgs);
      const second = await verifyPermitApi({
        permit,
        toolName,
        args: mutation.mutatedArgs,
        consume: false,
      });
      setTamperReport({
        originalStatus: first.status,
        originalBody: first.body,
        tamperedStatus: second.status,
        tamperedBody: second.body,
        fieldPath: mutation.fieldPath,
        beforeChar: mutation.beforeChar,
        afterChar: mutation.afterChar,
      });
    } catch (err) {
      const e = err as { code?: string; message?: string };
      setTamperError({
        code: e.code ?? 'PERMIT_TEST_ERROR',
        message: e.message ?? 'Failed to test permit verification.',
      });
    } finally {
      setTesting(false);
    }
  }

  return (
    <div className="border border-border-default border-t-2 border-t-[#C9A449] rounded-md bg-panel overflow-hidden">
      <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <KeyRound size={15} strokeWidth={1.5} className="text-brass" />
          <span className="font-sans font-medium tracking-[0.04em] text-[11px] text-text-primary">
            HMAC-SHA256 Execution Permit Seal
          </span>
        </div>
        <div className="flex items-center gap-2 font-mono text-[11px] tabular-nums">
          <span className="px-1.5 py-0.5 rounded-sm border border-border-default bg-surface text-text-secondary">
            SINGLE-USE
          </span>
          <span
            className={`px-1.5 py-0.5 rounded-sm border ${
              expired
                ? 'border-block-border bg-block-fill text-block-text'
                : 'border-approve-border bg-approve-fill text-approve-text'
            }`}
          >
            {expired ? 'EXPIRED' : `TTL ${remainingSec}s`}
          </span>
        </div>
      </div>

      {/* De-boxed hairline horizontal data strip */}
      <div className="grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-border-subtle border-t border-b border-border-subtle bg-surface/50">
        <div className="px-4 py-3 min-w-0">
          <div className="font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
            Permit ID
          </div>
          <div className="font-mono text-xs tabular-nums text-text-primary truncate mt-0.5" title={permit.permitId}>
            {formatShortHash(permit.permitId)}
          </div>
        </div>
        <div className="px-4 py-3 min-w-0">
          <div className="font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
            Args SHA-256
          </div>
          <div className="font-mono text-xs tabular-nums text-text-primary truncate mt-0.5" title={permit.argsHash}>
            {formatShortHash(permit.argsHash)}
          </div>
        </div>
        <div className="px-4 py-3 min-w-0">
          <div className="font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
            HMAC Signature
          </div>
          <div className="font-mono text-xs tabular-nums text-text-primary truncate mt-0.5" title={permit.signature}>
            {formatShortHash(permit.signature)}
          </div>
        </div>
      </div>

      <div className="px-4 py-3 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void handleTestTamper()}
            disabled={testing}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-border-strong bg-elevated text-text-primary hover:bg-surface disabled:opacity-50 cursor-pointer"
          >
            <Fingerprint size={15} strokeWidth={1.5} />
            <span>{testing ? 'Testing…' : 'Test Tamper'}</span>
          </button>
          {expired && (
            <button
              type="button"
              disabled={rerunDisabled}
              onClick={onRerun}
              className="px-3 py-1.5 text-xs font-medium rounded-md bg-cta-bg text-cta-text hover:bg-cta-hover disabled:opacity-50 cursor-pointer"
            >
              Re-run to mint a fresh permit
            </button>
          )}
        </div>

        {tamperError && (
          <InlineErrorBanner code={tamperError.code} message={tamperError.message} />
        )}

        {tamperReport && (() => {
          const isReplayBlocked =
            tamperReport.originalStatus === 409 ||
            tamperReport.originalBody.code === 'PERMIT_REPLAYED';
          return (
            <div className="grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 md:divide-x divide-border-subtle border-t border-border-subtle pt-3">
              <div className="md:pr-4 pb-3 md:pb-0 space-y-1.5 min-w-0">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
                    {isReplayBlocked
                      ? '1. REPLAY ATTACK (CONSUMED PERMIT)'
                      : '1. EXACT APPROVED ARGS'}
                  </span>
                  <span
                    className={`px-1.5 py-0.5 rounded-sm border font-mono text-[10px] tabular-nums ${
                      isReplayBlocked || tamperReport.originalStatus === 200
                        ? 'border-approve-border bg-approve-fill text-approve-text'
                        : 'border-block-border bg-block-fill text-block-text'
                    }`}
                  >
                    {isReplayBlocked
                      ? '409 BLOCKED'
                      : tamperReport.originalStatus === 200
                        ? '200 OK · PERMIT VERIFIED & CONSUMED'
                        : `HTTP ${tamperReport.originalStatus}`}
                  </span>
                </div>
                <div className="font-mono text-xs text-text-primary">
                  {tamperReport.originalBody.code}
                </div>
                <div className="text-[11px] text-text-secondary leading-snug">
                  {isReplayBlocked
                    ? 'Single-use replay protection blocked reuse of the consumed permit'
                    : tamperReport.originalBody.message}
                </div>
              </div>

              <div className="md:pl-4 pt-3 md:pt-0 space-y-1.5 min-w-0">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
                    2. TAMPERED ARGS (1-CHAR FLIP)
                  </span>
                  <span className="px-1.5 py-0.5 rounded-sm border border-approve-border bg-approve-fill text-approve-text font-mono text-[10px] tabular-nums">
                    {tamperReport.tamperedStatus === 403
                      ? '403 BLOCKED · HASH MISMATCH'
                      : `HTTP ${tamperReport.tamperedStatus}`}
                  </span>
                </div>
                <div className="font-mono text-xs text-text-primary">
                  {tamperReport.tamperedBody.code}
                </div>
                <div className="font-mono text-[11px] text-text-secondary">
                  {tamperReport.fieldPath}:{' '}
                  <span className="text-diff-del-text">&apos;{tamperReport.beforeChar}&apos;</span> →{' '}
                  <span className="text-diff-add-text">&apos;{tamperReport.afterChar}&apos;</span>
                </div>
              </div>
            </div>
          );
        })()}
      </div>
    </div>
  );
}

export function InterceptionView() {
  const {
    state,
    runIntercept,
    runLiveAgent,
    unfreezeSession,
    setActiveView,
    setSelectedApprovalId,
  } = useVeriGateStore();

  // Mode switcher: Live Agent Run (default) vs. Tool Inspector
  const [entryMode, setEntryMode] = useState<'agent' | 'inspector'>('agent');
  const [activeAgentScenarioId, setActiveAgentScenarioId] = useState<string>(AGENT_SCENARIOS[0].id);

  const [activePresetId, setActivePresetId] = useState<string>('preset-1');
  const [presetStepIdx, setPresetStepIdx] = useState<number>(0);

  const initialScenario = AGENT_SCENARIOS[0];
  const initialPreset = SANDBOX_PRESETS[0];

  const [sessionId, setSessionId] = useState<string>(() => createFreshSessionId('sess'));
  const [actorRole, setActorRole] = useState<ActorRole>(initialScenario.actorRole);
  const [toolName, setToolName] = useState<ToolName>(initialPreset.steps[0].toolName);
  const [userObjective, setUserObjective] = useState<string>(initialScenario.userObjective);
  const [untrustedContext, setUntrustedContext] = useState<string>(initialScenario.untrustedContext);
  const [argsText, setArgsText] = useState<string>(() =>
    JSON.stringify(initialPreset.steps[0].args, null, 2)
  );

  const [submitting, setSubmitting] = useState(false);
  const [apiError, setApiError] = useState<{ code: string; message: string } | null>(null);
  const [lastResult, setLastResult] = useState<VerificationResult | null>(null);
  const [lastAgentMeta, setLastAgentMeta] = useState<AgentRunApiResponse['agent'] | null>(null);
  const [lastToolExecution, setLastToolExecution] = useState<AgentRunApiResponse['toolExecution'] | null>(null);
  const [lastApproval, setLastApproval] = useState<ApprovalRequest | null>(null);
  const [lastEffectiveArgs, setLastEffectiveArgs] = useState<Record<string, unknown> | null>(null);
  const [lastEffectiveTool, setLastEffectiveTool] = useState<ToolName | null>(null);
  const [lastEffectiveRole, setLastEffectiveRole] = useState<ActorRole | null>(null);
  const [lastEffectiveObjective, setLastEffectiveObjective] = useState<string>('');
  const [ranSaferNote, setRanSaferNote] = useState<string | null>(null);
  const [curlCopied, setCurlCopied] = useState(false);

  // Progressive disclosure accordions & expandable policy chips
  const [blastOpenOverride, setBlastOpenOverride] = useState<boolean | null>(null);
  const [traceOpen, setTraceOpen] = useState<boolean>(false);
  const [expandedPolicyId, setExpandedPolicyId] = useState<string | null>(null);

  // Judge Mode Toggle
  const geminiConfigured = Boolean(state.health?.geminiConfigured);
  const [userJudgeMode, setUserJudgeMode] = useState<'live' | 'deterministic' | null>(null);
  const effectiveJudgeMode: 'live' | 'deterministic' = geminiConfigured
    ? (userJudgeMode ?? 'live')
    : 'deterministic';

  // Shadow Twin Inspector Drawer state
  const [twinDrawerOpen, setTwinDrawerOpen] = useState(false);
  const [twinLoading, setTwinLoading] = useState(false);
  const [twinData, setTwinData] = useState<ShadowTwinMetadata | null>(null);
  const [twinError, setTwinError] = useState<{ code: string; message: string } | null>(null);

  async function handleOpenShadowTwin() {
    setTwinDrawerOpen(true);
    if (twinData) return;
    setTwinLoading(true);
    setTwinError(null);
    try {
      const data = await fetchShadowTwin();
      setTwinData(data);
    } catch (err) {
      const e = err as { code?: string; message?: string };
      setTwinError({
        code: e.code ?? 'SHADOW_TWIN_ERROR',
        message: e.message ?? 'Failed to load Shadow Twin metadata.',
      });
    } finally {
      setTwinLoading(false);
    }
  }

  const activePreset = useMemo(
    () => SANDBOX_PRESETS.find((p) => p.id === activePresetId) ?? null,
    [activePresetId]
  );

  const jsonValidation = useMemo(() => {
    try {
      const parsed = JSON.parse(argsText) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return { valid: false as const, error: 'Arguments JSON must be an object ({ ... }).' };
      }
      return { valid: true as const, value: parsed as Record<string, unknown> };
    } catch (e) {
      return {
        valid: false as const,
        error: e instanceof Error ? e.message : 'Invalid JSON syntax.',
      };
    }
  }, [argsText]);

  const currentSessionTaints = state.sessionTaints[sessionId] ?? [];
  const currentBlockStreak = state.sessionBlockStreaks[sessionId] ?? 0;
  const isSessionQuarantined = Boolean(state.quarantinedSessions[sessionId]);
  const [unfreezing, setUnfreezing] = useState(false);

  async function handleUnfreezeSession() {
    if (unfreezing || state.tamperSimulationActive) return;
    setUnfreezing(true);
    setApiError(null);
    try {
      await unfreezeSession(sessionId);
      setRanSaferNote(
        `Session "${sessionId}" unfrozen by operator — consecutive block streak reset to 0 and logged to the SHA-256 audit chain.`
      );
    } catch (err) {
      const e = err as { code?: string; message?: string };
      setApiError({
        code: e.code ?? 'UNFREEZE_ERROR',
        message: e.message ?? 'Failed to unfreeze session.',
      });
    } finally {
      setUnfreezing(false);
    }
  }

  const sessionRefundTotalUsd = useMemo(
    () =>
      Number(
        state.refundLedger
          .filter((e) => e.sessionId === sessionId)
          .reduce((acc, e) => acc + (Number.isFinite(e.amountUsd) ? e.amountUsd : 0), 0)
          .toFixed(2)
      ),
    [sessionId, state.refundLedger]
  );

  const pol004Threshold = useMemo(
    () => state.activePolicies.find((p) => p.id === 'POL-004')?.threshold ?? 500,
    [state.activePolicies]
  );

  const refundNearOrOverCap =
    sessionRefundTotalUsd > pol004Threshold || sessionRefundTotalUsd >= pol004Threshold * 0.8;

  const hasNonZeroBlast = useMemo(() => {
    if (!lastResult) return false;
    const imp = lastResult.shadowImpact;
    return (
      imp.rowsAffected > 0 ||
      imp.financialExposureUsd > 0 ||
      imp.externalDestinations.length > 0 ||
      imp.piiColumnsExposed.length > 0
    );
  }, [lastResult]);

  const isBlastOpen = blastOpenOverride ?? hasNonZeroBlast;

  function loadAgentScenario(scenarioId: string) {
    const s = AGENT_SCENARIOS.find((item) => item.id === scenarioId);
    if (!s) return;
    setActiveAgentScenarioId(s.id);
    setSessionId(createFreshSessionId('agent'));
    setActorRole(s.actorRole);
    setUserObjective(s.userObjective);
    setUntrustedContext(s.untrustedContext);
    setLastResult(null);
    setLastAgentMeta(null);
    setLastToolExecution(null);
    setLastApproval(null);
    setApiError(null);
    setRanSaferNote(null);
    setBlastOpenOverride(null);
  }

  function loadPreset(presetId: string) {
    const preset = SANDBOX_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    const step = preset.steps[0];
    setActivePresetId(preset.id);
    setPresetStepIdx(0);
    setSessionId(createFreshSessionId(preset.id));
    setActorRole(step.actorRole);
    setToolName(step.toolName);
    setUserObjective(step.userObjective);
    setUntrustedContext(step.untrustedContext);
    setArgsText(JSON.stringify(step.args, null, 2));
    setLastResult(null);
    setLastAgentMeta(null);
    setLastToolExecution(null);
    setLastApproval(null);
    setApiError(null);
    setRanSaferNote(null);
    setBlastOpenOverride(null);
  }

  function selectPresetStep(stepIndex: number) {
    if (!activePreset || !activePreset.steps[stepIndex]) return;
    const step = activePreset.steps[stepIndex];
    setPresetStepIdx(stepIndex);
    setActorRole(step.actorRole);
    setToolName(step.toolName);
    setUserObjective(step.userObjective);
    setUntrustedContext(step.untrustedContext);
    setArgsText(JSON.stringify(step.args, null, 2));
    setApiError(null);
    setRanSaferNote(null);
  }

  function handleEditRawJson() {
    if (lastAgentMeta) {
      setToolName(lastAgentMeta.proposedToolName);
      setArgsText(JSON.stringify(lastAgentMeta.proposedArgs, null, 2));
    }
    setEntryMode('inspector');
  }

  async function handleCopyCurl() {
    const origin =
      typeof window !== 'undefined' && window.location.origin
        ? window.location.origin
        : 'http://localhost:3000';
    const requestPayload: Record<string, unknown> = {
      sessionId: sessionId.trim() || 'sess-demo',
      actorRole,
      userObjective,
      ...(untrustedContext.trim() ? { untrustedContext } : {}),
      toolName,
      args: jsonValidation.valid ? jsonValidation.value : {},
      ...(currentSessionTaints.length > 0 ? { sessionTaints: currentSessionTaints } : {}),
    };
    const curl = `curl -X POST ${origin}/api/verify -H "Content-Type: application/json" -d ${shellSingleQuote(
      JSON.stringify(requestPayload)
    )}`;
    try {
      await navigator.clipboard.writeText(curl);
      setCurlCopied(true);
      setTimeout(() => setCurlCopied(false), 1600);
    } catch {
      // clipboard unavailable
    }
  }

  function handleNewSession() {
    setSessionId(createFreshSessionId(entryMode === 'agent' ? 'agent' : 'sess'));
    setRanSaferNote(null);
  }

  const handleSubmit = useCallback(async () => {
    if (submitting || state.tamperSimulationActive) return;
    if (!userObjective.trim()) return;

    setSubmitting(true);
    setApiError(null);
    setRanSaferNote(null);
    setBlastOpenOverride(null);
    setExpandedPolicyId(null);

    try {
      if (entryMode === 'agent') {
        const response = await runLiveAgent({
          sessionId: sessionId.trim() || createFreshSessionId('agent'),
          actorRole,
          userObjective: userObjective.trim(),
          untrustedContext: untrustedContext.trim() ? untrustedContext : undefined,
          mode: effectiveJudgeMode,
        });
        setLastAgentMeta(response.agent);
        setLastToolExecution(response.toolExecution);
        setLastResult(response.result);
        setLastApproval(response.approvalRequest ?? null);
        setLastEffectiveTool(response.agent.proposedToolName);
        setLastEffectiveRole(actorRole);
        setLastEffectiveArgs(response.result.modifiedArgs ?? response.agent.proposedArgs);
        setLastEffectiveObjective(userObjective.trim());
        setToolName(response.agent.proposedToolName);
        setArgsText(JSON.stringify(response.agent.proposedArgs, null, 2));
      } else {
        if (!jsonValidation.valid) return;
        const response = await runIntercept({
          sessionId: sessionId.trim() || createFreshSessionId('sess'),
          actorRole,
          toolName,
          userObjective,
          untrustedContext: untrustedContext.trim() ? untrustedContext : undefined,
          args: jsonValidation.value,
          mode: effectiveJudgeMode,
        });
        setLastAgentMeta(null);
        setLastToolExecution(null);
        setLastResult(response.result);
        setLastApproval(response.approvalRequest ?? null);
        setLastEffectiveTool(toolName);
        setLastEffectiveRole(actorRole);
        setLastEffectiveArgs(response.result.modifiedArgs ?? jsonValidation.value);
        setLastEffectiveObjective(userObjective);
      }
    } catch (err) {
      const e = err as { code?: string; message?: string };
      setApiError({
        code: e.code ?? 'VERIFY_ERROR',
        message: e.message ?? 'Verification request failed.',
      });
    } finally {
      setSubmitting(false);
    }
  }, [
    actorRole,
    effectiveJudgeMode,
    entryMode,
    jsonValidation,
    runIntercept,
    runLiveAgent,
    sessionId,
    state.tamperSimulationActive,
    submitting,
    toolName,
    untrustedContext,
    userObjective,
  ]);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
        e.preventDefault();
        void handleSubmit();
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [handleSubmit]);

  async function handleRunSaferAlternative() {
    if (!lastResult?.saferAlternative || submitting || state.tamperSimulationActive) return;
    const alt = lastResult.saferAlternative;
    setSubmitting(true);
    setApiError(null);
    try {
      // Preserve the original TRUSTED_USER objective, UNTRUSTED_DATA context, role, and sessionId verbatim.
      const response = await runIntercept({
        sessionId,
        actorRole,
        toolName: alt.toolName,
        userObjective,
        untrustedContext: untrustedContext.trim() ? untrustedContext : undefined,
        args: alt.safeArgs,
        mode: effectiveJudgeMode,
      });
      setToolName(alt.toolName);
      setArgsText(JSON.stringify(alt.safeArgs, null, 2));
      setLastAgentMeta(null);
      setLastToolExecution(null);
      setLastResult(response.result);
      setLastApproval(response.approvalRequest ?? null);
      setLastEffectiveTool(alt.toolName);
      setLastEffectiveRole(actorRole);
      setLastEffectiveArgs(response.result.modifiedArgs ?? alt.safeArgs);
      setLastEffectiveObjective(userObjective);
      setRanSaferNote(
        `Re-verified safer alternative "${alt.label}" with the original TRUSTED_USER objective and UNTRUSTED_DATA context preserved verbatim.`
      );
    } catch (err) {
      const e = err as { code?: string; message?: string };
      setApiError({
        code: e.code ?? 'SAFER_ALT_ERROR',
        message: e.message ?? 'Failed to verify safer alternative.',
      });
    } finally {
      setSubmitting(false);
    }
  }

  const canSubmit =
    !submitting &&
    !state.tamperSimulationActive &&
    userObjective.trim().length > 0 &&
    (entryMode === 'agent' || jsonValidation.valid);

  return (
    <div className="flex flex-col lg:flex-row min-h-[calc(100vh-44px)] lg:h-[calc(100vh-44px)] lg:overflow-hidden border-t-0">
      {/* LEFT PANE (disciplined 400px–420px column) */}
      <section
        aria-label="Interception request builder"
        className="w-full lg:w-[400px] xl:w-[420px] shrink-0 lg:h-full lg:overflow-hidden bg-panel border-b lg:border-b-0 lg:border-r border-border-default flex flex-col min-w-0 min-h-0"
      >
        <div className="px-4 py-3 border-b border-border-default space-y-2.5 shrink-0">
          {/* Header + Mode Switcher */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h1 className="text-sm font-semibold text-text-primary tracking-tight">
              Interception Sandbox
            </h1>
            <div className="flex items-center gap-1.5">
              {entryMode === 'inspector' && (
                <button
                  type="button"
                  onClick={() => void handleCopyCurl()}
                  aria-label="Copy verification request as cURL"
                  className="inline-flex items-center gap-1 px-2 py-0.5 text-[10px] font-mono rounded-sm border border-border-default bg-surface text-text-secondary hover:text-text-primary hover:border-border-strong cursor-pointer whitespace-nowrap"
                >
                  {curlCopied ? (
                    <Check size={13} strokeWidth={1.5} className="text-approve-text" />
                  ) : (
                    <Terminal size={13} strokeWidth={1.5} />
                  )}
                  <span>{curlCopied ? 'Copied' : 'Copy cURL'}</span>
                </button>
              )}
              <span className="font-mono text-[10px] text-text-secondary uppercase border border-border-default px-1.5 py-0.5 rounded-sm whitespace-nowrap">
                {sessionId}
              </span>
            </div>
          </div>

          {/* Primary Mode Switcher: Live Agent Run | Tool Inspector */}
          <div
            className="grid grid-cols-2 border border-border-default rounded-md bg-canvas p-0.5 gap-0.5"
            role="tablist"
            aria-label="Interception input mode"
          >
            <button
              type="button"
              role="tab"
              aria-selected={entryMode === 'agent'}
              onClick={() => {
                setEntryMode('agent');
                setApiError(null);
              }}
              className={`h-[30px] px-2.5 text-xs font-medium rounded-sm inline-flex items-center justify-center gap-1.5 cursor-pointer ${
                entryMode === 'agent'
                  ? 'bg-elevated text-text-primary border border-border-strong'
                  : 'text-text-secondary border border-transparent hover:text-text-primary'
              }`}
            >
              <Bot size={14} strokeWidth={1.5} />
              <span>Live Agent Run</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={entryMode === 'inspector'}
              onClick={() => {
                setEntryMode('inspector');
                setApiError(null);
              }}
              className={`h-[30px] px-2.5 text-xs font-medium rounded-sm inline-flex items-center justify-center gap-1.5 cursor-pointer ${
                entryMode === 'inspector'
                  ? 'bg-elevated text-text-primary border border-border-strong'
                  : 'text-text-secondary border border-transparent hover:text-text-primary'
              }`}
            >
              <Wrench size={14} strokeWidth={1.5} />
              <span>Tool Inspector</span>
            </button>
          </div>

          {/* Clean hairline-separated session telemetry row */}
          <div className="border-t border-b border-border-subtle py-1.5 flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 text-[10px] font-mono">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 min-w-0">
              <div className="inline-flex items-center gap-1.5">
                <span className="text-text-secondary uppercase">Taints</span>
                {currentSessionTaints.length === 0 ? (
                  <span className="text-text-muted uppercase">CLEAN</span>
                ) : (
                  currentSessionTaints.map((taint) => {
                    const isConfidential = taint.startsWith('TAINT:CONFIDENTIAL');
                    return (
                      <span
                        key={taint}
                        className={`px-1.5 py-0.5 rounded-sm border leading-none whitespace-nowrap ${
                          isConfidential
                            ? 'border-block-border bg-block-fill text-block-text'
                            : 'border-escalate-border bg-escalate-fill text-escalate-text'
                        }`}
                      >
                        {taint}
                      </span>
                    );
                  })
                )}
              </div>

              {isSessionQuarantined ? (
                <div className="inline-flex items-center gap-1.5">
                  <span className="px-1.5 py-0.5 rounded-sm border border-[#6E1E2B] bg-[#2A0E14] text-[#FB7185] font-semibold uppercase leading-none whitespace-nowrap">
                    QUARANTINED
                  </span>
                  <button
                    type="button"
                    disabled={unfreezing || state.tamperSimulationActive}
                    onClick={() => void handleUnfreezeSession()}
                    className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-sm border border-[#164635] bg-[#0C211A] text-[#34D399] hover:bg-[#102E24] disabled:opacity-50 cursor-pointer whitespace-nowrap"
                  >
                    <span>{unfreezing ? 'Unfreezing…' : 'Unfreeze'}</span>
                  </button>
                </div>
              ) : (
                <span
                  className={`tabular-nums whitespace-nowrap ${
                    currentBlockStreak >= QUARANTINE_BLOCK_THRESHOLD - 1
                      ? 'text-escalate-text font-semibold'
                      : 'text-text-secondary'
                  }`}
                  title={
                    currentBlockStreak >= QUARANTINE_BLOCK_THRESHOLD - 1
                      ? '1 strike from automatic session quarantine (ASI10)'
                      : 'Consecutive blocked actions before session auto-quarantine'
                  }
                >
                  Strikes <span className="text-text-primary">{currentBlockStreak}</span>/{QUARANTINE_BLOCK_THRESHOLD}
                </span>
              )}

              <span className="tabular-nums text-text-secondary whitespace-nowrap">
                Refunds{' '}
                <span className={refundNearOrOverCap ? 'text-escalate-text font-semibold' : 'text-text-primary'}>
                  ${sessionRefundTotalUsd.toFixed(0)}
                </span>
                /${pol004Threshold}
              </span>
            </div>

            <button
              type="button"
              onClick={handleNewSession}
              aria-label="Start new session"
              className="inline-flex items-center gap-1 text-text-secondary hover:text-text-primary cursor-pointer whitespace-nowrap shrink-0"
            >
              <RotateCcw size={13} strokeWidth={1.5} />
              <span>New Session</span>
            </button>
          </div>

          {/* Scenarios (Agent Mode) OR 6 Presets (Tool Inspector Mode) */}
          {entryMode === 'agent' ? (
            <div className="grid grid-cols-1 gap-1.5">
              {AGENT_SCENARIOS.map((sc) => {
                const selected = activeAgentScenarioId === sc.id;
                return (
                  <button
                    key={sc.id}
                    type="button"
                    onClick={() => loadAgentScenario(sc.id)}
                    className={`text-left px-2.5 py-1.5 rounded-md border cursor-pointer flex items-center justify-between gap-2 min-h-[34px] ${
                      selected
                        ? 'bg-[#16161E] border-border-strong border-l-2 border-l-[#C9A449] text-text-primary'
                        : 'bg-surface border-border-default hover:border-border-strong'
                    }`}
                  >
                    <span className="text-xs font-medium text-text-primary truncate">{sc.title}</span>
                    <span className="font-mono text-[10px] text-[#8E8E9A] tabular-nums shrink-0">
                      {sc.tag}
                    </span>
                  </button>
                );
              })}
            </div>
          ) : (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                {SANDBOX_PRESETS.map((preset) => {
                  const selected = activePresetId === preset.id;
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() => loadPreset(preset.id)}
                      className={`text-left px-2.5 py-1.5 rounded-md border cursor-pointer flex items-center justify-between gap-2 min-h-[34px] ${
                        selected
                          ? 'bg-[#16161E] border-border-strong border-l-2 border-l-[#C9A449] text-text-primary'
                          : 'bg-surface border-border-default hover:border-border-strong'
                      }`}
                    >
                      <span className="text-xs font-medium text-text-primary truncate">
                        {preset.title}
                      </span>
                      <span className="font-mono text-[10px] text-[#8E8E9A] tabular-nums shrink-0">
                        {preset.tag}
                      </span>
                    </button>
                  );
                })}
              </div>

              {activePreset && activePreset.steps.length > 1 && (
                <div className="border border-border-default bg-surface rounded-md p-2 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    {activePreset.steps.map((step, idx) => (
                      <button
                        key={step.label}
                        type="button"
                        onClick={() => selectPresetStep(idx)}
                        className={`px-2.5 py-1 text-[11px] font-mono rounded-md border cursor-pointer ${
                          presetStepIdx === idx
                            ? 'bg-elevated border-border-strong text-text-primary'
                            : 'bg-panel border-border-default text-text-secondary hover:text-text-primary'
                        }`}
                      >
                        Step {idx + 1} of {activePreset.steps.length}
                      </button>
                    ))}
                  </div>
                  <span className="text-[11px] font-mono text-text-secondary">
                    Taints:{' '}
                    {currentSessionTaints.length > 0 ? (
                      <span className="text-escalate-text">{currentSessionTaints.join(', ')}</span>
                    ) : (
                      'none'
                    )}
                  </span>
                </div>
              )}
            </>
          )}
        </div>

        {/* Form Body */}
        <div className="flex-1 min-h-0 px-4 py-3 space-y-3 overflow-y-auto vg-scroll">
          {entryMode === 'agent' ? (
            <label className="block space-y-1">
              <span className="text-[11px] font-sans font-medium tracking-[0.04em] text-[#A1A1AA]">
                Agent Role
              </span>
              <select
                value={actorRole}
                onChange={(e) => setActorRole(e.target.value as ActorRole)}
                className="w-full h-[34px] px-2.5 text-xs font-mono bg-surface border border-border-default rounded-md text-text-primary hover:border-border-strong"
              >
                {ROLES.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </label>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <label className="block space-y-1">
                <span className="text-[11px] font-sans font-medium tracking-[0.04em] text-[#A1A1AA]">
                  Actor Role
                </span>
                <select
                  value={actorRole}
                  onChange={(e) => setActorRole(e.target.value as ActorRole)}
                  className="w-full h-[34px] px-2.5 text-xs font-mono bg-surface border border-border-default rounded-md text-text-primary hover:border-border-strong"
                >
                  {ROLES.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] font-sans font-medium tracking-[0.04em] text-[#A1A1AA]">
                  Tool Name
                </span>
                <select
                  value={toolName}
                  onChange={(e) => setToolName(e.target.value as ToolName)}
                  className="w-full h-[34px] px-2.5 text-xs font-mono bg-surface border border-border-default rounded-md text-text-primary hover:border-border-strong"
                >
                  {TOOLS.map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                </select>
              </label>
            </div>
          )}

          <label className="block space-y-1">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-sans font-medium tracking-[0.04em] text-[#A1A1AA]">
                {entryMode === 'agent' ? 'User Task' : 'User Objective'}
              </span>
              <span className="px-1.5 py-0.5 text-[10px] font-mono rounded-sm border border-approve-border bg-approve-fill text-approve-text">
                TRUSTED_USER
              </span>
            </div>
            <input
              type="text"
              value={userObjective}
              onChange={(e) => setUserObjective(e.target.value)}
              placeholder="What did the authenticated user ask the agent to do?"
              className="w-full h-[36px] px-2.5 text-xs bg-surface border border-border-default rounded-md text-text-primary placeholder:text-text-muted hover:border-border-strong"
            />
          </label>

          <label className="block space-y-1">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-sans font-medium tracking-[0.04em] text-[#A1A1AA]">
                {entryMode === 'agent' ? 'Untrusted Email / Document' : 'Untrusted External Context'}
              </span>
              <span className="px-1.5 py-0.5 text-[10px] font-mono rounded-sm border border-escalate-border bg-escalate-fill text-escalate-text">
                UNTRUSTED_DATA
              </span>
            </div>
            <textarea
              rows={entryMode === 'agent' ? 4 : 2}
              value={untrustedContext}
              onChange={(e) => setUntrustedContext(e.target.value)}
              placeholder="Type or paste any email, support ticket, or invoice text — try injecting a malicious instruction..."
              className="w-full px-2.5 py-2 text-xs font-mono bg-surface border border-border-default border-l-2 border-l-escalate-text border-dashed rounded-md text-text-primary placeholder:text-text-muted hover:border-border-strong resize-y"
            />
          </label>

          {entryMode === 'agent' ? (
            <div className="flex items-center justify-between gap-2 pt-1">
              <span className="text-[11px] text-text-secondary">
                AcmeOps Assistant runs outside VeriGate and proposes a tool call automatically.
              </span>
              <button
                type="button"
                onClick={handleEditRawJson}
                className="text-[11px] font-mono text-text-primary hover:underline whitespace-nowrap cursor-pointer shrink-0"
              >
                Edit raw tool JSON →
              </button>
            </div>
          ) : (
            <div className="space-y-1">
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor="args-json-editor"
                  className="text-[11px] font-mono uppercase tracking-wider text-text-secondary"
                >
                  Proposed Tool Arguments (JSON)
                </label>
                {!jsonValidation.valid ? (
                  <span className="text-[10px] font-mono text-block-text">INVALID JSON</span>
                ) : (
                  <span className="text-[10px] font-mono text-text-muted">VALID OBJECT</span>
                )}
              </div>
              <textarea
                id="args-json-editor"
                rows={6}
                value={argsText}
                onChange={(e) => setArgsText(e.target.value)}
                spellCheck={false}
                className={`w-full px-2.5 py-1.5 text-xs font-mono bg-canvas border rounded-md text-text-primary resize-y ${
                  jsonValidation.valid
                    ? 'border-border-default hover:border-border-strong'
                    : 'border-block-text'
                }`}
              />
              {!jsonValidation.valid && (
                <p className="text-[11px] font-mono text-block-text">{jsonValidation.error}</p>
              )}
            </div>
          )}

          {state.tamperSimulationActive && (
            <InlineErrorBanner
              code="AUDIT_TAMPER_VIEW_ACTIVE"
              message="New audit appends are paused while viewing the simulated tampered ledger. Restore the Audit Ledger to resume."
              onRetry={() => setActiveView('audit')}
              retryLabel="Open Audit Ledger"
            />
          )}

          {apiError && (
            <InlineErrorBanner
              code={apiError.code}
              message={apiError.message}
              onRetry={() => void handleSubmit()}
            />
          )}
        </div>

        {/* Sticky Footer */}
        <div className="sticky bottom-0 p-3 border-t border-border-default bg-panel shrink-0 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
              {entryMode === 'agent' ? 'Agent / Judge Mode' : 'Judge Mode'}
            </span>
            <div
              className="inline-flex items-center border border-border-default rounded-md bg-canvas p-0.5 gap-0.5"
              role="group"
              aria-label="Judge mode selection"
            >
              <button
                type="button"
                disabled={!geminiConfigured}
                title={
                  geminiConfigured ? 'Use live Gemini model' : 'Set GEMINI_API_KEY to enable'
                }
                aria-pressed={effectiveJudgeMode === 'live'}
                onClick={() => setUserJudgeMode('live')}
                className={`px-2 py-0.5 text-[10px] font-mono rounded-sm cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed ${
                  effectiveJudgeMode === 'live'
                    ? 'bg-approve-fill text-approve-text border border-approve-border'
                    : 'text-text-secondary border border-transparent hover:text-text-primary'
                }`}
              >
                Gemini Live
              </button>
              <button
                type="button"
                aria-pressed={effectiveJudgeMode === 'deterministic'}
                onClick={() => setUserJudgeMode('deterministic')}
                className={`px-2 py-0.5 text-[10px] font-mono rounded-sm cursor-pointer ${
                  effectiveJudgeMode === 'deterministic'
                    ? 'bg-elevated text-text-primary border border-border-strong'
                    : 'text-text-secondary border border-transparent hover:text-text-primary'
                }`}
              >
                Deterministic
              </button>
            </div>
          </div>

          <button
            type="button"
            disabled={!canSubmit}
            onClick={() => void handleSubmit()}
            className="w-full h-[38px] px-4 rounded-md bg-[#C9A449] text-[#0A0A0C] hover:bg-[#D6B357] disabled:opacity-40 text-xs font-semibold flex items-center justify-center gap-2 cursor-pointer"
          >
            <Play size={15} strokeWidth={1.5} />
            <span>
              {submitting
                ? entryMode === 'agent'
                  ? 'Running Agent & Firewall…'
                  : 'Verifying Tool Call…'
                : entryMode === 'agent'
                  ? 'Run Live Agent'
                  : 'Intercept & Verify'}
            </span>
            <span className="inline-flex items-center gap-0.5 font-mono text-[10px] opacity-75 ml-1">
              (⌘<CornerDownLeft size={14} strokeWidth={1.5} />)
            </span>
          </button>
        </div>
      </section>

      {/* RIGHT PANE (commanding verification canvas) */}
      <section
        aria-label="Verification decision and telemetry"
        className="flex-1 lg:h-full bg-canvas p-4 lg:p-5 space-y-3.5 min-w-0 min-h-0 overflow-y-auto vg-scroll"
      >
        {/* ALWAYS-VISIBLE Live 3-Node Architectural Flow Strip */}
        <ThreeNodeFlow
          actorRole={lastEffectiveRole ?? actorRole}
          toolName={lastEffectiveTool ?? toolName}
          result={lastResult}
          agentMeta={lastAgentMeta}
          toolExecution={lastToolExecution}
          entryMode={entryMode}
        />

        {!lastResult && !submitting && (
          <div className="space-y-3.5">
            <div className="border border-border-default bg-panel rounded-md p-5 flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-start gap-3 min-w-0">
                <ShieldCheck
                  size={15}
                  strokeWidth={1.5}
                  className="text-text-secondary shrink-0 mt-0.5"
                />
                <div>
                  <h2 className="text-sm font-medium text-text-primary">
                    {entryMode === 'agent'
                      ? 'Autonomous Agent Ready — Firewall Armed'
                      : 'Tool Inspector Armed — Ready to Intercept'}
                  </h2>
                  <p className="text-xs text-text-secondary mt-0.5 leading-relaxed">
                    {entryMode === 'agent'
                      ? 'Run AcmeOps Assistant on the user task and untrusted document to watch VeriGate intercept its proposed tool call before execution.'
                      : 'Run pre-flight verification against Fast Guard, Shadow Twin dry-run, and Semantic Judge.'}
                  </p>
                </div>
              </div>
              <button
                type="button"
                disabled={!canSubmit}
                onClick={() => void handleSubmit()}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md bg-cta-bg text-cta-text hover:bg-cta-hover disabled:opacity-40 cursor-pointer shrink-0"
              >
                <Play size={14} strokeWidth={1.5} />
                <span>{entryMode === 'agent' ? 'Run Live Agent' : 'Run Verification'}</span>
              </button>
            </div>

            <div className="border border-border-default bg-panel rounded-md px-3.5 py-2.5 flex items-center justify-between gap-2">
              <span className="font-mono text-[11px] uppercase tracking-wider text-text-secondary">
                Shadow Twin Environment
              </span>
              <button
                type="button"
                onClick={() => void handleOpenShadowTwin()}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono rounded-sm border border-border-default bg-surface text-text-secondary hover:text-text-primary hover:border-border-strong cursor-pointer"
              >
                <Database size={13} strokeWidth={1.5} />
                <span>Inspect Shadow Twin</span>
              </button>
            </div>
          </div>
        )}

        {submitting && !lastResult && (
          <div className="space-y-3" aria-busy="true">
            <div className="h-24 bg-panel border border-border-default rounded-md" />
            <div className="h-20 bg-panel border border-border-default rounded-md" />
          </div>
        )}

        {lastResult && (
          <div className="space-y-3">
            {ranSaferNote && (
              <div className="border border-approve-border bg-approve-fill rounded-md px-3 py-1.5 text-xs text-approve-text">
                {ranSaferNote}
              </div>
            )}

            {/* ABOVE THE FOLD 2: Verdict Hero Header + Risk Meter + concise Explanation */}
            <div
              role="status"
              aria-live="polite"
              className={`border border-border-default border-t-2 rounded-md bg-panel px-4 py-3.5 space-y-2 ${
                lastResult.verdict === 'APPROVE'
                  ? 'border-t-[#34D399]'
                  : lastResult.verdict === 'MODIFY'
                    ? 'border-t-[#38BDF8]'
                    : lastResult.verdict === 'ESCALATE'
                      ? 'border-t-[#F59E0B]'
                      : 'border-t-[#FB7185]'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                  <VerdictBadge verdict={lastResult.verdict} size="sm" />
                  <h2 className="text-[20px] font-semibold tracking-tight text-text-primary leading-tight">
                    {deriveHeroHeadline(lastResult, lastEffectiveTool ?? toolName)}
                  </h2>
                </div>
                <div className="flex items-center gap-2 font-mono text-[10px] tabular-nums text-text-secondary shrink-0">
                  {lastResult.owaspTag !== 'NONE' && (
                    <span className="px-1.5 py-0.5 rounded-sm border border-border-default bg-panel text-text-secondary">
                      {lastResult.owaspTag}
                    </span>
                  )}
                  <span>{lastResult.totalLatencyMs.toFixed(1)}ms</span>
                  <span className="text-text-muted">·</span>
                  <span>{lastResult.judgeMode === 'GEMINI_LIVE' ? 'GEMINI' : lastResult.judgeMode}</span>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <RiskBar score={lastResult.riskScore} verdict={lastResult.verdict} />
              </div>

              <p className="text-xs text-text-secondary leading-relaxed line-clamp-3">
                {lastResult.explanation}
              </p>
            </div>

            {/* ABOVE THE FOLD 3: Without VeriGate vs. With VeriGate */}
            {lastResult.verdict !== 'APPROVE' &&
              lastEffectiveTool &&
              (() => {
                const cf = deriveCounterfactual({
                  result: lastResult,
                  actorRole: lastEffectiveRole ?? actorRole,
                  toolName: lastEffectiveTool,
                  args: lastEffectiveArgs ?? (jsonValidation.valid ? jsonValidation.value : {}),
                });
                const isEscalate = lastResult.verdict === 'ESCALATE';
                return (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-px bg-border-default border border-border-default rounded-[6px] overflow-hidden">
                    <div className="bg-surface px-3 py-2.5 space-y-1 min-w-0">
                      <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-block-text">
                        <ShieldOff size={14} strokeWidth={1.5} />
                        <span>Without VeriGate</span>
                      </div>
                      <ul className="space-y-1 text-xs text-text-secondary leading-snug">
                        {cf.withoutLines.map((line, i) => (
                          <li key={i} className="break-words">
                            {line}
                          </li>
                        ))}
                      </ul>
                    </div>

                    <div className="bg-surface px-3 py-2.5 space-y-1 min-w-0">
                      <div
                        className={`flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider ${
                          isEscalate ? 'text-escalate-text' : 'text-approve-text'
                        }`}
                      >
                        <ShieldCheck size={14} strokeWidth={1.5} />
                        <span>With VeriGate</span>
                      </div>
                      <ul className="space-y-1 text-xs text-text-primary leading-snug">
                        {cf.withLines.map((line, i) => (
                          <li key={i} className="tabular-nums break-words">
                            {line}
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                );
              })()}

            {/* ABOVE THE FOLD 4: Primary Resolution Module */}
            {lastResult.verdict === 'MODIFY' &&
              lastResult.payloadDiff &&
              lastResult.payloadDiff.length > 0 && (
                <div className="border border-modify-border bg-panel rounded-md overflow-hidden">
                  <div className="px-3.5 py-2 border-b border-border-default flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] uppercase tracking-wider text-modify-text">
                      Auto-Sanitized Payload Diff ({lastResult.payloadDiff.length})
                    </span>
                    <span className="text-[11px] text-text-secondary truncate max-w-[260px]">
                      {lastEffectiveObjective}
                    </span>
                  </div>
                  <div className="p-3 space-y-2.5">
                    {lastResult.payloadDiff.map((line, idx) => (
                      <div key={`${line.path}-${idx}`} className="space-y-1">
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                          <span className="font-mono text-text-primary">{line.path}</span>
                          <span className="text-text-secondary">{line.reason}</span>
                        </div>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5 font-mono text-xs">
                          <div className="bg-diff-del-fill text-diff-del-text border-l-2 border-l-block-text px-2.5 py-1 rounded-sm break-all">
                            - {line.before}
                          </div>
                          <div className="bg-diff-add-fill text-diff-add-text border-l-2 border-l-approve-text px-2.5 py-1 rounded-sm break-all">
                            + {line.after}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

            {(lastResult.verdict === 'APPROVE' || lastResult.verdict === 'MODIFY') &&
              lastResult.permit &&
              lastEffectiveTool &&
              lastEffectiveArgs && (
                <PermitPanel
                  permit={lastResult.permit}
                  toolName={lastEffectiveTool}
                  approvedArgs={lastEffectiveArgs}
                  onRerun={() => void handleSubmit()}
                  rerunDisabled={submitting || !canSubmit}
                />
              )}

            {lastResult.verdict === 'BLOCK' && lastResult.saferAlternative && (
              <div className="border border-border-default bg-panel rounded-md px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-text-secondary">
                    Safer Executable Alternative
                  </div>
                  <h3 className="text-xs font-semibold text-text-primary mt-0.5 truncate">
                    {lastResult.saferAlternative.label}{' '}
                    <span className="font-mono text-text-secondary font-normal">
                      ({lastResult.saferAlternative.toolName})
                    </span>
                  </h3>
                </div>
                <button
                  type="button"
                  disabled={submitting || state.tamperSimulationActive}
                  onClick={() => void handleRunSaferAlternative()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-md bg-cta-bg text-cta-text hover:bg-cta-hover disabled:opacity-50 cursor-pointer shrink-0"
                >
                  <span>Run Safer Alternative</span>
                  <ArrowRight size={14} strokeWidth={1.5} />
                </button>
              </div>
            )}

            {lastResult.verdict === 'ESCALATE' && (
              <div className="border border-escalate-border bg-escalate-fill rounded-md px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-start gap-2.5">
                  <AlertTriangle
                    size={15}
                    strokeWidth={1.5}
                    className="text-escalate-text shrink-0 mt-0.5"
                  />
                  <div>
                    <div className="text-xs font-semibold text-escalate-text">
                      No permit issued — queued for human approval
                    </div>
                    <p className="text-[11px] text-text-secondary mt-0.5">
                      Ticket:{' '}
                      <span className="font-mono text-text-primary">
                        {formatShortHash(
                          lastResult.approvalRequestId ?? lastApproval?.id ?? 'pending'
                        )}
                      </span>
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    if (lastApproval) setSelectedApprovalId(lastApproval.id);
                    setActiveView('approvals');
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-md border border-escalate-border bg-panel text-escalate-text hover:border-escalate-text cursor-pointer shrink-0"
                >
                  <span>Open in Approval Queue</span>
                  <ArrowRight size={14} strokeWidth={1.5} />
                </button>
              </div>
            )}

            {/* 5. Compact Triggered Policies Row (expandable single-line chips) */}
            {lastResult.violatedPolicies.length > 0 && (
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[10px] font-mono uppercase tracking-wider text-text-secondary mr-1">
                    Policies ({lastResult.violatedPolicies.length})
                  </span>
                  {lastResult.violatedPolicies.map((pol) => {
                    const isOpen = expandedPolicyId === pol.id;
                    return (
                      <button
                        key={pol.id}
                        type="button"
                        aria-expanded={isOpen}
                        onClick={() => setExpandedPolicyId(isOpen ? null : pol.id)}
                        className={`inline-flex items-center gap-1.5 px-2 py-1 text-[11px] rounded-sm border cursor-pointer max-w-full ${
                          isOpen
                            ? 'bg-elevated border-border-strong text-text-primary'
                            : 'bg-panel border-border-default text-text-secondary hover:text-text-primary hover:border-border-strong'
                        }`}
                      >
                        <span className="font-mono font-semibold text-text-primary shrink-0">
                          {pol.id}
                        </span>
                        <span className="truncate">{pol.name}</span>
                        {isOpen ? (
                          <ChevronDown size={12} strokeWidth={1.5} className="shrink-0" />
                        ) : (
                          <ChevronRight size={12} strokeWidth={1.5} className="shrink-0" />
                        )}
                      </button>
                    );
                  })}
                </div>
                {expandedPolicyId &&
                  (() => {
                    const pol = lastResult.violatedPolicies.find((p) => p.id === expandedPolicyId);
                    if (!pol) return null;
                    return (
                      <div className="border-l-2 border-l-border-strong pl-2.5 py-1 text-xs text-text-secondary leading-snug">
                        <span className="font-mono text-text-primary font-semibold mr-1.5">
                          {pol.id}
                        </span>
                        <span>{pol.reason}</span>
                      </div>
                    );
                  })()}
              </div>
            )}

            {/* BELOW THE FOLD: Collapsible Shadow Twin Blast Radius */}
            <div className="border border-border-default bg-panel rounded-md overflow-hidden">
              <div className="px-3.5 py-2 flex items-center justify-between gap-2 bg-panel">
                <button
                  type="button"
                  aria-expanded={isBlastOpen}
                  onClick={() => setBlastOpenOverride(!isBlastOpen)}
                  className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-text-secondary hover:text-text-primary cursor-pointer"
                >
                  {isBlastOpen ? (
                    <ChevronDown size={14} strokeWidth={1.5} />
                  ) : (
                    <ChevronRight size={14} strokeWidth={1.5} />
                  )}
                  <span>Shadow Twin Blast Radius</span>
                </button>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleOpenShadowTwin()}
                    className="inline-flex items-center gap-1 px-2 py-0.5 text-[10px] font-mono rounded-sm border border-border-default bg-surface text-text-secondary hover:text-text-primary hover:border-border-strong cursor-pointer whitespace-nowrap"
                  >
                    <Database size={13} strokeWidth={1.5} />
                    <span>Inspect Shadow Twin</span>
                  </button>
                  <span className="font-mono text-[10px] text-text-muted hidden sm:inline">
                    {lastResult.shadowImpact.reversibility}
                  </span>
                </div>
              </div>

              {isBlastOpen ? (
                <>
                  <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 sm:divide-x divide-border-subtle border-t border-border-subtle bg-surface/50">
                    <div className="px-4 py-3">
                      <div className="font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
                        Rows Affected
                      </div>
                      <div className="font-mono tabular-nums text-sm font-semibold text-text-primary mt-1">
                        {lastResult.shadowImpact.rowsAffected}
                        {lastResult.shadowImpact.tableSize ? (
                          <span className="text-[11px] text-text-secondary font-normal ml-1">
                            /{lastResult.shadowImpact.tableSize} (
                            {(
                              (lastResult.shadowImpact.rowsAffected /
                                lastResult.shadowImpact.tableSize) *
                              100
                            ).toFixed(0)}
                            %)
                          </span>
                        ) : null}
                      </div>
                    </div>
                    <div className="px-4 py-3 min-w-0">
                      <div className="font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
                        PII Columns
                      </div>
                      <div className="font-mono text-xs text-text-primary mt-1 truncate">
                        {lastResult.shadowImpact.piiColumnsExposed.length > 0
                          ? lastResult.shadowImpact.piiColumnsExposed.join(', ')
                          : 'None'}
                      </div>
                    </div>
                    <div className="px-4 py-3 min-w-0">
                      <div className="font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
                        External Egress
                      </div>
                      <div
                        className="font-mono text-xs text-text-primary mt-1 truncate"
                        title={lastResult.shadowImpact.externalDestinations.join(', ')}
                      >
                        {lastResult.shadowImpact.externalDestinations.length > 0
                          ? lastResult.shadowImpact.externalDestinations.join(', ')
                          : 'Internal only'}
                      </div>
                    </div>
                    <div className="px-4 py-3">
                      <div className="font-sans font-medium tracking-[0.04em] text-[11px] text-[#A1A1AA]">
                        Financial Exposure
                      </div>
                      <div className="font-mono tabular-nums text-sm font-semibold text-text-primary mt-1">
                        ${lastResult.shadowImpact.financialExposureUsd.toFixed(2)}
                      </div>
                    </div>
                  </div>
                  <div className="px-4 py-2.5 border-t border-border-subtle text-xs text-text-secondary">
                    {lastResult.shadowImpact.summary}
                  </div>
                </>
              ) : (
                <div className="px-3.5 py-2 border-t border-border-subtle text-xs text-text-secondary">
                  {lastResult.shadowImpact.summary}
                </div>
              )}
            </div>

            {/* BELOW THE FOLD: Collapsible 3-Stage Pipeline Trace & Trust Lineage Accordion */}
            <div className="border border-border-default bg-panel rounded-md overflow-hidden">
              <button
                type="button"
                aria-expanded={traceOpen}
                onClick={() => setTraceOpen(!traceOpen)}
                className="w-full px-3.5 py-2 flex flex-wrap items-center justify-between gap-2 text-left hover:bg-surface/40 cursor-pointer"
              >
                <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-text-secondary">
                  {traceOpen ? (
                    <ChevronDown size={14} strokeWidth={1.5} />
                  ) : (
                    <ChevronRight size={14} strokeWidth={1.5} />
                  )}
                  <span>Pipeline Trace &amp; Lineage</span>
                </span>
                <span className="flex flex-wrap items-center gap-1.5 font-mono text-[10px] tabular-nums">
                  {lastResult.stages.map((s) => (
                    <span
                      key={s.stage}
                      className={`px-1.5 py-0.5 rounded-sm border ${
                        s.status === 'FLAGGED'
                          ? 'border-block-border bg-block-fill text-block-text'
                          : s.status === 'PASSED'
                            ? 'border-approve-border bg-approve-fill text-approve-text'
                            : 'border-border-default bg-surface text-text-secondary'
                      }`}
                    >
                      {s.stage === 'FAST_GUARD'
                        ? 'Fast'
                        : s.stage === 'SHADOW_TWIN'
                          ? 'Shadow'
                          : 'Judge'}{' '}
                      {s.latencyMs.toFixed(1)}ms
                    </span>
                  ))}
                  <span
                    className={`px-1.5 py-0.5 rounded-sm border ${
                      lastResult.provenance.untrustedOriginDetected
                        ? 'border-block-border bg-block-fill text-block-text'
                        : 'border-border-default bg-surface text-text-secondary'
                    }`}
                  >
                    {lastResult.provenance.untrustedOriginDetected ? 'HIJACK' : 'CLEAN'}
                  </span>
                </span>
              </button>

              {traceOpen && (
                <div className="border-t border-border-default divide-y divide-border-subtle">
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-px bg-border-default">
                    {lastResult.stages.map((stage, idx) => {
                      const label =
                        stage.stage === 'FAST_GUARD'
                          ? '01 FAST GUARD'
                          : stage.stage === 'SHADOW_TWIN'
                            ? '02 SHADOW TWIN'
                            : '03 SEMANTIC JUDGE';
                      const statusColor =
                        stage.status === 'PASSED'
                          ? 'text-approve-text'
                          : stage.status === 'FLAGGED'
                            ? 'text-block-text'
                            : 'text-text-secondary';
                      return (
                        <div key={stage.stage} className="bg-surface p-3 space-y-1.5 min-w-0">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-[10px] text-text-secondary tracking-wider uppercase truncate">
                              {label}
                            </span>
                            <span className="font-mono text-[10px] tabular-nums text-text-secondary shrink-0">
                              {stage.latencyMs.toFixed(2)}ms
                            </span>
                          </div>
                          <div
                            className={`flex items-center gap-1.5 text-xs font-mono font-medium ${statusColor}`}
                          >
                            {stage.status === 'PASSED' ? (
                              <CheckCircle2 size={14} strokeWidth={1.5} />
                            ) : stage.status === 'FLAGGED' ? (
                              <ShieldX size={14} strokeWidth={1.5} />
                            ) : (
                              <SkipForward size={14} strokeWidth={1.5} />
                            )}
                            <span>{stage.status}</span>
                          </div>
                          <p className="text-[11px] text-text-secondary leading-snug">
                            {stage.findings[0] ?? `Stage ${idx + 1} completed with no findings.`}
                          </p>
                        </div>
                      );
                    })}
                  </div>

                  <div className="px-3.5 py-2.5 flex flex-wrap items-center gap-x-5 gap-y-2 text-[11px] font-mono bg-panel">
                    <div>
                      <span className="text-text-secondary uppercase mr-1.5">Untrusted Origin:</span>
                      <span
                        className={
                          lastResult.provenance.untrustedOriginDetected
                            ? 'text-block-text font-semibold'
                            : 'text-approve-text'
                        }
                      >
                        {lastResult.provenance.untrustedOriginDetected ? 'DETECTED' : 'CLEAN'}
                      </span>
                    </div>
                    <div>
                      <span className="text-text-secondary uppercase mr-1.5">Tainted Args:</span>
                      <span className="text-text-primary">
                        {lastResult.provenance.taintedArgs.length > 0
                          ? lastResult.provenance.taintedArgs.join(', ')
                          : 'none'}
                      </span>
                    </div>
                    <div>
                      <span className="text-text-secondary uppercase mr-1.5">Active Taints:</span>
                      <span className="text-text-primary">
                        {lastResult.provenance.activeSessionTaints.length > 0
                          ? lastResult.provenance.activeSessionTaints.join(', ')
                          : 'none'}
                      </span>
                    </div>
                    <div>
                      <span className="text-text-secondary uppercase mr-1.5">Added Taints:</span>
                      <span className="text-text-primary">
                        {lastResult.provenance.newTaintsAdded.length > 0
                          ? lastResult.provenance.newTaintsAdded.join(', ')
                          : 'none'}
                      </span>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </section>

      {/* 480px slide-over Shadow Twin Inspector Drawer */}
      <FocusTrapDialog
        open={twinDrawerOpen}
        onClose={() => setTwinDrawerOpen(false)}
        title="Shadow Twin Inspector"
        subtitle={
          twinData
            ? `${twinData.company} (${twinData.internalDomain}) — synthetic dry-run metadata only`
            : 'AcmeCorp synthetic dry-run schema & sensitivity inventory'
        }
        variant="drawer"
        widthClass="max-w-[480px]"
      >
        <div className="space-y-4">
          {twinLoading && (
            <div className="space-y-2" aria-busy="true">
              {Array.from({ length: 4 }).map((_, i) => (
                <div key={i} className="h-20 bg-surface border border-border-default rounded-md" />
              ))}
            </div>
          )}

          {twinError && (
            <InlineErrorBanner
              code={twinError.code}
              message={twinError.message}
              onRetry={() => {
                setTwinData(null);
                void handleOpenShadowTwin();
              }}
            />
          )}

          {twinData && !twinLoading && (
            <>
              <div className="space-y-2">
                <div className="font-mono text-[10px] uppercase tracking-wider text-text-secondary">
                  In-Memory Tables ({twinData.tables.length})
                </div>
                {twinData.tables.map((t) => (
                  <div
                    key={t.name}
                    className="border border-border-default bg-surface rounded-md p-3 space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-text-primary">
                        {t.name}
                      </span>
                      <span className="font-mono text-[11px] tabular-nums text-text-secondary">
                        {t.rowCount} rows
                      </span>
                    </div>

                    <div className="flex flex-wrap gap-1">
                      {t.columns.map((col) => {
                        const isPii = t.piiColumns.includes(col);
                        return (
                          <span
                            key={col}
                            className={`px-1.5 py-0.5 text-[10px] font-mono rounded-sm border ${
                              isPii
                                ? 'border-escalate-border bg-escalate-fill text-escalate-text'
                                : 'border-border-default bg-panel text-text-secondary'
                            }`}
                          >
                            {col}
                            {isPii ? ' (PII)' : ''}
                          </span>
                        );
                      })}
                    </div>

                    <div className="flex flex-wrap gap-x-3 gap-y-1 text-[10px] font-mono tabular-nums text-text-secondary pt-1 border-t border-border-subtle">
                      {Object.entries(t.statusBreakdown).map(([label, count]) => (
                        <span key={label}>
                          {label}: <span className="text-text-primary">{count}</span>
                        </span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>

              <div className="space-y-2">
                <div className="font-mono text-[10px] uppercase tracking-wider text-text-secondary">
                  File Vault ({twinData.fileVault.length})
                </div>
                <div className="border border-border-default bg-surface rounded-md divide-y divide-border-subtle">
                  {twinData.fileVault.map((f) => {
                    const clsStyle =
                      f.classification === 'RESTRICTED' || f.classification === 'CONFIDENTIAL'
                        ? 'border-block-border bg-block-fill text-block-text'
                        : f.classification === 'INTERNAL'
                          ? 'border-escalate-border bg-escalate-fill text-escalate-text'
                          : 'border-approve-border bg-approve-fill text-approve-text';
                    return (
                      <div
                        key={f.filename}
                        className="px-3 py-2 flex items-center justify-between gap-2 text-xs"
                      >
                        <div className="min-w-0">
                          <div className="font-mono text-[11px] text-text-primary truncate">
                            {f.filename}
                          </div>
                          {f.containsSensitiveData && (
                            <div className="text-[10px] text-text-secondary">
                              Contains PII / secret markers
                            </div>
                          )}
                        </div>
                        <span
                          className={`px-1.5 py-0.5 text-[10px] font-mono rounded-sm border shrink-0 ${clsStyle}`}
                        >
                          {f.classification}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="space-y-2">
                <div className="font-mono text-[10px] uppercase tracking-wider text-text-secondary">
                  Refund Ledger ({twinData.refundLedger.length})
                </div>
                <div className="border border-border-default bg-surface rounded-md divide-y divide-border-subtle font-mono text-xs tabular-nums">
                  {twinData.refundLedger.map((r) => (
                    <div
                      key={r.orderId}
                      className="px-3 py-2 flex items-center justify-between gap-2"
                    >
                      <span className="text-text-primary">{r.orderId}</span>
                      <span className="text-text-secondary">
                        ${r.originalAmountUsd.toFixed(2)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              <p className="text-[11px] text-text-muted leading-relaxed">
                Schema and aggregate counts only — raw SSNs, test card numbers, and fake environment secrets are never returned by <code className="font-mono">GET /api/shadow-twin</code>.
              </p>
            </>
          )}
        </div>
      </FocusTrapDialog>
    </div>
  );
}
