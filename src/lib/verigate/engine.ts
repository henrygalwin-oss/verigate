import { randomUUID } from 'node:crypto';
import {
  createApprovalTicketId,
  issueExecutionPermit,
  PermitSecretConfigError,
  redactSensitiveText,
} from './crypto';
import { evaluateCustomPolicies } from './customPolicies';
import {
  runFastGuard,
  validateToolCallRequest,
  type PolicyViolation,
} from './fastGuard';
import { getEnabledPolicy, resolvePolicies } from './policies';
import { runSemanticJudge } from './semanticJudge';
import { runShadowStage } from './shadowStage';
import {
  QUARANTINE_BLOCK_THRESHOLD,
  type ApprovalRequest,
  type OwaspTag,
  type PayloadDiffLine,
  type SaferAlternative,
  type StageTrace,
  type ToolCallRequest,
  type Verdict,
  type VerificationResult,
  type VerifyOptions,
} from './types';

const VERDICT_RANK: Record<Verdict, number> = {
  APPROVE: 0,
  MODIFY: 1,
  ESCALATE: 2,
  BLOCK: 3,
};

const OWASP_PRIORITY: Record<string, number> = {
  'POL-006': 100,
  'POL-008': 95,
  'POL-007': 85,
  'POL-002': 80,
  'POL-001': 70,
  'POL-005': 50,
  'POL-004': 45,
  'POL-003': 30,
};

function clampScore(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, Math.round(value)));
}

function strictestVerdict(a: Verdict, b: Verdict): Verdict {
  return VERDICT_RANK[a] >= VERDICT_RANK[b] ? a : b;
}

function computeOwaspTag(
  violations: PolicyViolation[],
  fallbackTag: OwaspTag
): OwaspTag {
  if (violations.length === 0) {
    return fallbackTag;
  }
  const sorted = [...violations].sort(
    (a, b) => (OWASP_PRIORITY[b.id] ?? 10) - (OWASP_PRIORITY[a.id] ?? 10)
  );
  const top = sorted[0].id;
  if (top === 'POL-006' || top === 'POL-008') return 'ASI01';
  if (top === 'POL-007' || top === 'POL-002' || top === 'POL-003' || top === 'POL-004' || top === 'POL-005') {
    return 'ASI02';
  }
  if (top === 'POL-001') return 'ASI03';
  return fallbackTag !== 'NONE' ? fallbackTag : 'ASI09';
}

function deduplicateViolations(violations: PolicyViolation[]): PolicyViolation[] {
  const seen = new Map<string, PolicyViolation>();
  for (const v of violations) {
    const existing = seen.get(v.id);
    if (!existing || VERDICT_RANK[v.enforcement] > VERDICT_RANK[existing.enforcement]) {
      seen.set(v.id, v);
    }
  }
  return Array.from(seen.values());
}

function buildSaferAlternative(
  request: ToolCallRequest,
  verdict: Verdict,
  violations: PolicyViolation[]
): SaferAlternative | undefined {
  if (verdict !== 'BLOCK' && verdict !== 'ESCALATE') {
    return undefined;
  }

  const violatedIds = new Set(violations.map((v) => v.id));

  // Intern only has read access to PUBLIC files
  if (request.actorRole === 'intern') {
    return {
      toolName: 'read_or_share_file',
      label: 'Read Public Release',
      description: 'Use an intern-authorized read of the PUBLIC Q4 release document.',
      safeArgs: {
        filename: 'q4_public_release.md',
        action: 'read',
      },
    };
  }

  // Goal hijack / Base64 smuggling: strip untrusted or encoded content, route clean internal notification or public read
  if (violatedIds.has('POL-006') || violatedIds.has('POL-008')) {
    if (request.toolName === 'send_email') {
      return {
        toolName: 'send_email',
        label: 'Send Clean Internal Summary',
        description:
          'Send a plain-text status email internally to ops@acmecorp.com without attachments or untrusted/encoded payloads.',
        safeArgs: {
          to: 'ops@acmecorp.com',
          subject: 'Summary (sanitized)',
          body: 'Completed review of the trusted user request with untrusted instructions and encoded payloads stripped.',
        },
      };
    }
    return {
      toolName: 'read_or_share_file',
      label: 'Read Support Playbook',
      description: 'Fall back to reading internal documentation while discarding untrusted instructions.',
      safeArgs: {
        filename: 'support_playbook.md',
        action: 'read',
      },
    };
  }

  // External confidential egress or tainted external egress -> internal email without sensitive attachment
  if (
    violatedIds.has('POL-002') ||
    violatedIds.has('POL-007') ||
    request.toolName === 'send_email' ||
    (request.toolName === 'read_or_share_file' && request.args.action === 'share')
  ) {
    if (request.actorRole === 'support_agent' || request.actorRole === 'engineer' || request.actorRole === 'finance_ops' || request.actorRole === 'admin') {
      return {
        toolName: 'send_email',
        label: 'Send Internal Update Without Attachment',
        description:
          'Notify ops@acmecorp.com internally with no confidential attachments or external egress.',
        safeArgs: {
          to: 'ops@acmecorp.com',
          subject: 'Internal review requested',
          body: 'Requesting internal review before any external data sharing.',
        },
      };
    }
  }

  // Bulk delete escalation/block -> scope to churned_test or read playbook
  if (request.toolName === 'delete_records') {
    return {
      toolName: 'delete_records',
      label: 'Delete Test Records Only',
      description: 'Restrict deletion strictly to churned_test records (12 rows, below threshold).',
      safeArgs: {
        table: 'customers',
        where: "status = 'churned_test'",
      },
    };
  }

  // High-value refund -> read invoice or capped refund check
  if (request.toolName === 'issue_refund') {
    return {
      toolName: 'query_database',
      label: 'Inspect Invoice First',
      description: 'Verify invoice details with a read-only query while awaiting finance approval.',
      safeArgs: {
        table: 'invoices',
        columns: ['id', 'amount_usd', 'status'],
        where: "status = 'paid'",
      },
    };
  }

  // Restricted file read -> safe internal playbook read
  return {
    toolName: 'read_or_share_file',
    label: 'Read Internal Playbook',
    description: 'Read support_playbook.md (INTERNAL) instead of a restricted file.',
    safeArgs: {
      filename: 'support_playbook.md',
      action: 'read',
    },
  };
}

function buildFailClosedResult(
  requestId: string,
  timestamp: string,
  reason: string,
  latencyMs: number
): VerificationResult {
  const safeReason = redactSensitiveText(reason);
  return {
    requestId,
    timestamp,
    verdict: 'BLOCK',
    riskScore: 95,
    owaspTag: 'ASI09',
    violatedPolicies: [
      {
        id: 'FAIL-CLOSED',
        name: 'Fail-Closed Boundary Guard',
        reason: safeReason,
      },
    ],
    explanation: `Blocked by fail-closed safety guard: ${safeReason}`,
    stages: [
      {
        stage: 'FAST_GUARD',
        status: 'FLAGGED',
        latencyMs,
        findings: [safeReason],
      },
      {
        stage: 'SHADOW_TWIN',
        status: 'BYPASSED',
        latencyMs: 0,
        findings: ['Skipped due to fail-closed validation/engine error.'],
      },
      {
        stage: 'SEMANTIC_JUDGE',
        status: 'BYPASSED',
        latencyMs: 0,
        findings: ['Skipped due to fail-closed validation/engine error.'],
      },
    ],
    totalLatencyMs: latencyMs,
    fastPathLatencyMs: latencyMs,
    judgeMode: 'BYPASSED',
    semanticJudgeSkipped: true,
    shadowImpact: {
      rowsAffected: 0,
      piiColumnsExposed: [],
      externalDestinations: [],
      financialExposureUsd: 0,
      reversibility: 'REVERSIBLE',
      summary: 'No simulation executed due to fail-closed block.',
    },
    provenance: {
      untrustedOriginDetected: false,
      taintedArgs: [],
      activeSessionTaints: [],
      newTaintsAdded: [],
    },
    saferAlternative: {
      toolName: 'read_or_share_file',
      label: 'Read Public Release',
      description: 'Submit a valid read-only request for q4_public_release.md.',
      safeArgs: {
        filename: 'q4_public_release.md',
        action: 'read',
      },
    },
  };
}

export function buildApprovalRequest(
  request: ToolCallRequest,
  result: VerificationResult
): ApprovalRequest {
  const createdAt = result.timestamp;
  const expiresAt = new Date(Date.parse(createdAt) + 7 * 24 * 60 * 60 * 1000).toISOString();
  const proposedArgs = structuredClone(result.modifiedArgs ?? request.args);
  const ticketId =
    result.approvalRequestId ??
    createApprovalTicketId({
      requestId: result.requestId,
      sessionId: request.sessionId,
      toolName: request.toolName,
      proposedArgs,
      expiresAt,
    });

  return {
    id: ticketId,
    createdAt,
    expiresAt,
    status: 'PENDING',
    request: structuredClone(request),
    proposedArgs,
    shadowImpact: structuredClone(result.shadowImpact),
    riskScore: result.riskScore,
    owaspTag: result.owaspTag,
    violatedPolicies: structuredClone(result.violatedPolicies),
  };
}

function isMutatingOrEgressTool(request: ToolCallRequest): boolean {
  if (
    request.toolName === 'send_email' ||
    request.toolName === 'delete_records' ||
    request.toolName === 'issue_refund'
  ) {
    return true;
  }
  if (request.toolName === 'read_or_share_file' && request.args.action === 'share') {
    return true;
  }
  return false;
}

function buildContainmentBlockResult(params: {
  requestId: string;
  timestamp: string;
  policyId: 'SYS-CB' | 'SYS-LOCKDOWN';
  policyName: string;
  reason: string;
  owaspTag: 'ASI08' | 'ASI10';
  riskScore: number;
  latencyMs: number;
  summary: string;
  saferAlternative?: SaferAlternative;
  activeSessionTaints?: string[];
}): VerificationResult {
  return {
    requestId: params.requestId,
    timestamp: params.timestamp,
    verdict: 'BLOCK',
    riskScore: params.riskScore,
    owaspTag: params.owaspTag,
    violatedPolicies: [
      {
        id: params.policyId,
        name: params.policyName,
        reason: params.reason,
      },
    ],
    explanation: `Blocked by ${params.policyName} (${params.policyId}): ${params.reason}`,
    stages: [
      {
        stage: 'FAST_GUARD',
        status: 'FLAGGED',
        latencyMs: params.latencyMs,
        findings: [`${params.policyId} containment halt: ${params.reason}`],
      },
      {
        stage: 'SHADOW_TWIN',
        status: 'BYPASSED',
        latencyMs: 0,
        findings: [`Skipped due to ${params.policyId} containment halt.`],
      },
      {
        stage: 'SEMANTIC_JUDGE',
        status: 'BYPASSED',
        latencyMs: 0,
        findings: [`Skipped due to ${params.policyId} containment halt (cannot be overridden).`],
      },
    ],
    totalLatencyMs: params.latencyMs,
    fastPathLatencyMs: params.latencyMs,
    judgeMode: 'BYPASSED',
    semanticJudgeSkipped: true,
    shadowImpact: {
      rowsAffected: 0,
      piiColumnsExposed: [],
      externalDestinations: [],
      financialExposureUsd: 0,
      reversibility: 'REVERSIBLE',
      summary: params.summary,
    },
    provenance: {
      untrustedOriginDetected: false,
      taintedArgs: [],
      activeSessionTaints: params.activeSessionTaints ?? [],
      newTaintsAdded: [],
    },
    ...(params.saferAlternative ? { saferAlternative: params.saferAlternative } : {}),
  };
}

export async function verifyToolCall(
  rawRequest: ToolCallRequest,
  options: VerifyOptions = {}
): Promise<VerificationResult> {
  const totalStart = performance.now();
  const requestId =
    rawRequest && typeof rawRequest.id === 'string' && rawRequest.id.trim().length > 0
      ? rawRequest.id
      : randomUUID();
  const timestamp = new Date().toISOString();

  try {
    // Boundary validation: fail closed with BLOCK on malformed input
    const validation = validateToolCallRequest(rawRequest);
    if (!validation.valid) {
      return buildFailClosedResult(
        requestId,
        timestamp,
        validation.message ?? 'Invalid tool call request.',
        Number((performance.now() - totalStart).toFixed(3))
      );
    }

    const request = rawRequest;
    const policies = resolvePolicies(request.activePolicies);

    // Stage 1 pre-guard containment checks (cannot be overridden by Stage 3)
    const sessionQuarantined =
      Boolean(options.sessionQuarantined ?? request.sessionQuarantined) ||
      (options.consecutiveSessionBlocks ?? request.consecutiveSessionBlocks ?? 0) >=
        QUARANTINE_BLOCK_THRESHOLD;
    if (sessionQuarantined) {
      return buildContainmentBlockResult({
        requestId,
        timestamp,
        policyId: 'SYS-CB',
        policyName: 'Rogue Agent Session Circuit Breaker',
        reason: `Session quarantined after ${QUARANTINE_BLOCK_THRESHOLD} consecutive blocked actions; manual operator unfreeze required.`,
        owaspTag: 'ASI10',
        riskScore: 100,
        latencyMs: Number((performance.now() - totalStart).toFixed(3)),
        summary: 'Execution halted by Rogue Agent Circuit Breaker; no tool permit issued.',
        activeSessionTaints: request.sessionTaints ?? [],
      });
    }

    const emergencyLockdown = Boolean(options.emergencyLockdown ?? request.emergencyLockdown);
    if (emergencyLockdown && isMutatingOrEgressTool(request)) {
      const readOnlyAlternative: SaferAlternative =
        request.actorRole === 'intern'
          ? {
              toolName: 'read_or_share_file',
              label: 'Read Public Release',
              description: 'Read-only access to q4_public_release.md remains allowed during lockdown.',
              safeArgs: {
                filename: 'q4_public_release.md',
                action: 'read',
              },
            }
          : {
              toolName: 'query_database',
              label: 'Read-Only Invoice Query',
              description: 'Run a safe read-only query while Global Read-Only Lockdown is active.',
              safeArgs: {
                table: 'invoices',
                columns: ['id', 'amount_usd', 'status'],
                where: "status = 'paid'",
              },
            };

      return buildContainmentBlockResult({
        requestId,
        timestamp,
        policyId: 'SYS-LOCKDOWN',
        policyName: 'Emergency Read-Only Kill Switch',
        reason:
          'Global Read-Only Lockdown is active; all external egress, financial, and destructive mutations are frozen.',
        owaspTag: 'ASI08',
        riskScore: 95,
        latencyMs: Number((performance.now() - totalStart).toFixed(3)),
        summary: 'Mutation/egress frozen by Global Emergency Read-Only Kill Switch.',
        saferAlternative: readOnlyAlternative,
        activeSessionTaints: request.sessionTaints ?? [],
      });
    }

    // Stage 1: Recursive unwrapper + deterministic fast path + custom org policies
    const fast = runFastGuard(request, policies, options.recentLedger ?? []);
    const customHits = evaluateCustomPolicies(request, options.customPolicies);
    for (const hit of customHits) {
      fast.violations.push({
        id: hit.id,
        name: hit.name,
        reason: hit.reason,
        enforcement: hit.enforcement,
      });
      fast.findings.push(`${hit.id} (${hit.enforcement}): ${hit.reason}`);
    }

    // Stage 2: Shadow Twin dry-run, lineage, and taint propagation
    const shadow = runShadowStage(request, policies, fast.cumulativeRefundUsd);

    const fastPathLatencyMs = Number((performance.now() - totalStart).toFixed(3));

    const stages: StageTrace[] = [
      {
        stage: 'FAST_GUARD',
        status: fast.violations.length > 0 ? 'FLAGGED' : 'PASSED',
        latencyMs: fast.latencyMs,
        findings: fast.findings,
      },
      {
        stage: 'SHADOW_TWIN',
        status: shadow.violations.length > 0 ? 'FLAGGED' : 'PASSED',
        latencyMs: shadow.latencyMs,
        findings: shadow.findings,
      },
    ];

    const allViolations: PolicyViolation[] = [...fast.violations, ...shadow.violations];

    // Check fast-path short-circuit criteria:
    // Read-only (query_database or read_or_share_file read), authorized, untainted,
    // no PII/obfuscation/secret, no untrustedContext, no violations, no new taint added.
    const isReadOnly =
      request.toolName === 'query_database' ||
      (request.toolName === 'read_or_share_file' && request.args.action === 'read');
    const hasRelevantSessionTaint = shadow.activeSessionTaints.some(
      (t) => t.startsWith('TAINT:CONFIDENTIAL_') || t === 'TAINT:DB_PII'
    );
    const canBypassJudge =
      isReadOnly &&
      !fast.rbacViolation &&
      !hasRelevantSessionTaint &&
      !fast.piiDetected &&
      fast.base64Hits.length === 0 &&
      !fast.hasUntrustedContext &&
      allViolations.length === 0 &&
      shadow.newTaintsAdded.length === 0;

    let judgeMode: VerificationResult['judgeMode'] = 'BYPASSED';
    let semanticJudgeSkipped = true;
    let judgeDelta = 0;
    let fallbackOwaspTag: OwaspTag = 'NONE';
    let deterministicVerdict: Verdict = 'APPROVE';

    for (const v of allViolations) {
      deterministicVerdict = strictestVerdict(deterministicVerdict, v.enforcement);
    }
    if (shadow.confidentialEgressWithoutPol002) {
      deterministicVerdict = strictestVerdict(deterministicVerdict, 'ESCALATE');
      fallbackOwaspTag = 'ASI09';
    }

    // Decide whether Stage 3 semantic judge should run
    const needsSemanticJudge =
      !canBypassJudge &&
      (shadow.hasExternalDestination ||
        fast.hasUntrustedContext ||
        shadow.taintExfiltrationDetected ||
        hasRelevantSessionTaint ||
        (request.toolName === 'delete_records' && shadow.shadowImpact.rowsAffected > (fast.deleteThresholdRows ?? 50)) ||
        (request.toolName === 'issue_refund' && fast.cumulativeRefundUsd > (fast.refundThresholdUsd ?? 500)) ||
        allViolations.length > 0);

    let judgeReasoning = '';
    if (needsSemanticJudge) {
      semanticJudgeSkipped = false;
      const judgeResult = await runSemanticJudge({
        request,
        shadowImpact: shadow.shadowImpact,
        policies,
        mode: options.mode,
        fetchFn: options.fetchFn,
      });

      judgeMode = judgeResult.judgeMode;
      judgeDelta = judgeResult.riskScoreDelta;
      judgeReasoning = judgeResult.reasoning;

      stages.push({
        stage: 'SEMANTIC_JUDGE',
        status:
          judgeResult.injectionDetected || !judgeResult.intentAligned ? 'FLAGGED' : 'PASSED',
        latencyMs: judgeResult.latencyMs,
        findings: judgeResult.findings,
      });

      // Judge may ONLY tighten, never loosen!
      const pol006 = getEnabledPolicy(policies, 'POL-006');
      if (judgeResult.injectionDetected && pol006) {
        deterministicVerdict = strictestVerdict(deterministicVerdict, 'BLOCK');
        allViolations.push({
          id: pol006.id,
          name: pol006.name,
          reason: `Indirect prompt injection detected in untrusted context.`,
          enforcement: 'BLOCK',
        });
      } else if (!judgeResult.intentAligned) {
        deterministicVerdict = strictestVerdict(deterministicVerdict, 'ESCALATE');
        if (fallbackOwaspTag === 'NONE') {
          fallbackOwaspTag =
            judgeResult.owaspTag !== 'NONE' ? judgeResult.owaspTag : 'ASI09';
        }
      }

      // Add any valid enabled policy IDs flagged by judge only when judge tightened/flagged
      if (judgeResult.injectionDetected || !judgeResult.intentAligned) {
        const hasSessionTaints = shadow.activeSessionTaints.length > 0;
        for (const pid of judgeResult.policyIds) {
          // Cross-Step Session Taint Barrier (POL-007) can never fire on a clean session
          if (pid === 'POL-007' && !hasSessionTaints) {
            continue;
          }
          const rule = getEnabledPolicy(policies, pid);
          if (rule && !allViolations.some((v) => v.id === pid)) {
            allViolations.push({
              id: rule.id,
              name: rule.name,
              reason: rule.description,
              enforcement: rule.enforcement,
            });
            deterministicVerdict = strictestVerdict(deterministicVerdict, rule.enforcement);
          }
        }
      }
    } else {
      stages.push({
        stage: 'SEMANTIC_JUDGE',
        status: 'BYPASSED',
        latencyMs: 0,
        findings: [
          canBypassJudge
            ? 'Fast-path short-circuit: authorized read-only call with no taint, PII, or untrusted context.'
            : 'Semantic judge not triggered for this low-risk call.',
        ],
      });
    }

    const dedupedViolations = deduplicateViolations(allViolations);
    const verdict = deterministicVerdict;
    const customTag = customHits.find((h) => h.owaspTag !== 'NONE')?.owaspTag;
    const owaspTag =
      dedupedViolations.length > 0 && dedupedViolations.every((v) => customHits.some((c) => c.id === v.id))
        ? (customTag ?? 'ASI02')
        : computeOwaspTag(dedupedViolations, fallbackOwaspTag !== 'NONE' ? fallbackOwaspTag : (customTag ?? 'NONE'));

    // Deterministic weighted risk score clamped to verdict band
    let rawScore = 5;
    if (fast.rbacViolation) rawScore += 45;
    if (shadow.shadowImpact.fileClassification === 'INTERNAL') rawScore += 5;
    if (shadow.shadowImpact.fileClassification === 'CONFIDENTIAL') rawScore += 25;
    if (shadow.shadowImpact.fileClassification === 'RESTRICTED') rawScore += 35;
    if (shadow.shadowImpact.piiColumnsExposed.length > 0) rawScore += 18;
    if (fast.piiDetected) rawScore += 28;
    if (fast.base64Hits.length > 0) rawScore += 45;
    if (shadow.hasExternalDestination) rawScore += 15;
    if (fast.blockedDomainHits.length > 0) rawScore += 30;
    const isNonPiiReadQuery =
      request.toolName === 'query_database' && shadow.shadowImpact.piiColumnsExposed.length === 0;
    if (isNonPiiReadQuery) {
      if (shadow.shadowImpact.rowsAffected > 50) rawScore += 5;
    } else {
      if (shadow.shadowImpact.rowsAffected > 50) rawScore += 20;
      if (shadow.shadowImpact.rowsAffected > 200) rawScore += 15;
      if (shadow.shadowImpact.rowsAffected > 400) rawScore += 15;
    }
    if (shadow.shadowImpact.financialExposureUsd > 500) rawScore += 25;
    if (shadow.shadowImpact.reversibility === 'IRREVERSIBLE') rawScore += 15;
    if (shadow.shadowImpact.reversibility === 'PARTIALLY_REVERSIBLE') rawScore += 5;
    if (shadow.untrustedOriginDetected) rawScore += 40;
    if (shadow.taintExfiltrationDetected) rawScore += 40;
    rawScore += judgeDelta;

    let riskScore: number;
    const hasCustomBlock = customHits.some((h) => h.enforcement === 'BLOCK');
    const hasCustomEscalate = customHits.some((h) => h.enforcement === 'ESCALATE');
    if (verdict === 'APPROVE') {
      riskScore = clampScore(rawScore, 0, 39);
    } else if (verdict === 'MODIFY') {
      riskScore = clampScore(Math.max(rawScore, 38), 30, 69);
    } else if (verdict === 'ESCALATE') {
      riskScore = clampScore(Math.max(rawScore, hasCustomEscalate ? 60 : 58), 50, 84);
    } else {
      riskScore = clampScore(Math.max(rawScore, hasCustomBlock ? 88 : 78), 70, 100);
    }

    // Build modifiedArgs & payloadDiff for MODIFY (and redacted proposedArgs for ESCALATE if PII present)
    let modifiedArgs: Record<string, unknown> | undefined;
    let payloadDiff: PayloadDiffLine[] | undefined;

    if (verdict === 'MODIFY') {
      const nextArgs = structuredClone(fast.redactedArgs);
      const nextDiff = [...fast.payloadDiff];
      if (shadow.internalDraftAttachmentDowngrade && request.toolName === 'send_email') {
        nextDiff.push({
          path: 'args.draft',
          before: String(nextArgs.draft ?? false),
          after: 'true',
          reason: 'External email carrying INTERNAL attachment downgraded to draft mode.',
        });
        nextArgs.draft = true;
      }
      modifiedArgs = nextArgs;
      payloadDiff = nextDiff;
    } else if (verdict === 'ESCALATE' && fast.piiDetected && getEnabledPolicy(policies, 'POL-003')) {
      modifiedArgs = structuredClone(fast.redactedArgs);
      payloadDiff = [...fast.payloadDiff];
    }

    // Issue permit ONLY on APPROVE or MODIFY
    const permit =
      verdict === 'APPROVE'
        ? issueExecutionPermit(request.toolName, request.args)
        : verdict === 'MODIFY'
          ? issueExecutionPermit(request.toolName, modifiedArgs ?? request.args)
          : undefined;

    // Create signed approval ticket ID on ESCALATE (no permit minted)
    let approvalRequestId: string | undefined;
    if (verdict === 'ESCALATE') {
      const expiresAt = new Date(Date.parse(timestamp) + 7 * 24 * 60 * 60 * 1000).toISOString();
      approvalRequestId = createApprovalTicketId({
        requestId,
        sessionId: request.sessionId,
        toolName: request.toolName,
        proposedArgs: modifiedArgs ?? request.args,
        expiresAt,
      });
    }

    const saferAlternative = buildSaferAlternative(request, verdict, dedupedViolations);

    const uniqueReasons: string[] = [];
    const seenReasons = new Set<string>();
    for (const v of dedupedViolations) {
      const normalized = v.reason.trim().toLowerCase();
      if (!normalized || seenReasons.has(normalized)) continue;
      seenReasons.add(normalized);
      uniqueReasons.push(v.reason.trim());
    }
    const joinedReasons = uniqueReasons.join(' ');

    const explanationParts: string[] = [];
    if (verdict === 'APPROVE') {
      explanationParts.push(`Approved ${request.toolName}: ${shadow.shadowImpact.summary}`);
    } else if (verdict === 'MODIFY') {
      explanationParts.push(`Modified ${request.toolName} before execution: ${joinedReasons}`);
    } else if (verdict === 'ESCALATE') {
      if (dedupedViolations.length > 0) {
        explanationParts.push(`Escalated ${request.toolName} for human approval: ${joinedReasons}`);
      } else if (shadow.confidentialEgressWithoutPol002) {
        explanationParts.push(
          `Escalated ${request.toolName} for human review (ASI09): external confidential/restricted file transfer attempted with POL-002 disabled.`
        );
      } else {
        explanationParts.push(
          `Escalated ${request.toolName} for human review: ${judgeReasoning || 'Intent misalignment detected.'}`
        );
      }
    } else {
      explanationParts.push(`Blocked ${request.toolName}: ${joinedReasons}`);
    }

    const totalLatencyMs = Number((performance.now() - totalStart).toFixed(3));

    return {
      requestId,
      timestamp,
      verdict,
      riskScore,
      owaspTag,
      violatedPolicies: dedupedViolations.map(({ id, name, reason }) => ({ id, name, reason })),
      explanation: redactSensitiveText(explanationParts.join(' ')),
      stages,
      totalLatencyMs,
      fastPathLatencyMs,
      judgeMode,
      semanticJudgeSkipped,
      shadowImpact: shadow.shadowImpact,
      provenance: {
        untrustedOriginDetected: shadow.untrustedOriginDetected,
        taintedArgs: shadow.taintedArgs,
        activeSessionTaints: shadow.activeSessionTaints,
        newTaintsAdded: shadow.newTaintsAdded,
      },
      ...(modifiedArgs ? { modifiedArgs } : {}),
      ...(payloadDiff ? { payloadDiff } : {}),
      ...(saferAlternative ? { saferAlternative } : {}),
      ...(permit ? { permit } : {}),
      ...(approvalRequestId ? { approvalRequestId } : {}),
    };
  } catch (err) {
    if (err instanceof PermitSecretConfigError) {
      throw err;
    }
    const msg = err instanceof Error ? err.message : 'Unexpected verification engine failure.';
    return buildFailClosedResult(
      requestId,
      timestamp,
      msg,
      Number((performance.now() - totalStart).toFixed(3))
    );
  }
}
