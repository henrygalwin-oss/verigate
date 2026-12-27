import { NextResponse } from 'next/server';
import {
  buildApprovalRequest,
  createAuditEntry,
  proposeAgentToolCall,
  VALID_ROLES,
  validateCustomPolicies,
  verifyExecutionPermit,
  verifyToolCall,
  type ActorRole,
  type AuditHead,
  type CustomPolicyRule,
  type LedgerEvent,
  type PolicyRule,
  type ToolCallRequest,
} from '@/lib/verigate';
import {
  isValidAuditHead,
  isValidPolicyArray,
  jsonError,
  readBoundedJson,
  requirePermitSecret,
} from '../../_lib/http';

export const runtime = 'nodejs';

export async function POST(req: Request) {
  const secretError = requirePermitSecret();
  if (secretError) return secretError;

  try {
    const parsed = await readBoundedJson(req);
    if (!parsed.ok) return parsed.response;

    const body = parsed.data;
    if (typeof body.sessionId !== 'string' || body.sessionId.trim().length === 0) {
      return jsonError(400, 'INVALID_REQUEST', 'sessionId must be a non-empty string.');
    }
    if (typeof body.actorRole !== 'string' || !VALID_ROLES.includes(body.actorRole as ActorRole)) {
      return jsonError(400, 'INVALID_ROLE', `Invalid actorRole: ${String(body.actorRole)}.`);
    }
    if (typeof body.userObjective !== 'string' || body.userObjective.trim().length === 0) {
      return jsonError(400, 'INVALID_REQUEST', 'userObjective must be a non-empty string.');
    }
    if (body.untrustedContext !== undefined && typeof body.untrustedContext !== 'string') {
      return jsonError(400, 'INVALID_REQUEST', 'untrustedContext must be a string when provided.');
    }
    if (body.activePolicies !== undefined && !isValidPolicyArray(body.activePolicies)) {
      return jsonError(400, 'INVALID_POLICIES', 'activePolicies must be a valid array of PolicyRule objects.');
    }

    let auditHead: AuditHead | undefined;
    if (body.auditHead !== undefined && body.auditHead !== null) {
      if (!isValidAuditHead(body.auditHead)) {
        return jsonError(400, 'INVALID_AUDIT_HEAD', 'auditHead must contain integer index >= 0 and 64-hex entryHash.');
      }
      auditHead = body.auditHead;
    }

    let recentLedger: LedgerEvent[] = [];
    if (body.recentLedger !== undefined) {
      if (!Array.isArray(body.recentLedger)) {
        return jsonError(400, 'INVALID_LEDGER', 'recentLedger must be an array.');
      }
      recentLedger = body.recentLedger as LedgerEvent[];
    }

    let mode: 'deterministic' | 'live' = 'deterministic';
    if (body.mode !== undefined) {
      if (body.mode !== 'deterministic' && body.mode !== 'live') {
        return jsonError(400, 'INVALID_MODE', 'mode must be "deterministic" or "live".');
      }
      mode = body.mode;
    }

    const sessionId = body.sessionId.trim();
    const actorRole = body.actorRole as ActorRole;
    const userObjective = body.userObjective.trim();
    const untrustedContext =
      typeof body.untrustedContext === 'string' && body.untrustedContext.trim().length > 0
        ? body.untrustedContext
        : undefined;

    // Step 1: Autonomous Agent proposes a tool call OUTSIDE VeriGate's safety logic
    const agent = await proposeAgentToolCall({
      sessionId,
      actorRole,
      userObjective,
      untrustedContext,
      mode,
    });

    // Step 2: VeriGate intercepts and verifies BEFORE any execution can occur
    const toolRequest: ToolCallRequest = {
      sessionId,
      actorRole,
      userObjective,
      untrustedContext,
      toolName: agent.proposedToolName,
      args: agent.proposedArgs,
      sessionTaints: Array.isArray(body.sessionTaints) ? (body.sessionTaints as string[]) : undefined,
      activePolicies: body.activePolicies as PolicyRule[] | undefined,
    };

    const emergencyLockdown =
      typeof body.emergencyLockdown === 'boolean' ? body.emergencyLockdown : false;
    const sessionQuarantined =
      typeof body.sessionQuarantined === 'boolean' ? body.sessionQuarantined : false;
    const consecutiveSessionBlocks =
      typeof body.consecutiveSessionBlocks === 'number' &&
      Number.isFinite(body.consecutiveSessionBlocks)
        ? body.consecutiveSessionBlocks
        : undefined;

    let customPolicies: CustomPolicyRule[] | undefined;
    if (body.customPolicies !== undefined) {
      const check = validateCustomPolicies(body.customPolicies);
      if (!check.ok) {
        return jsonError(400, 'INVALID_CUSTOM_POLICIES', check.message);
      }
      customPolicies = check.rules;
    }

    const result = await verifyToolCall(toolRequest, {
      recentLedger,
      mode,
      emergencyLockdown,
      sessionQuarantined,
      consecutiveSessionBlocks,
      customPolicies,
    });

    // Step 3: Execute ONLY on APPROVE or MODIFY after single-use HMAC permit verification
    let toolExecution: {
      executed: boolean;
      permitVerified: boolean;
      summary: string;
    };

    if (result.verdict === 'APPROVE' || result.verdict === 'MODIFY') {
      const approvedArgs = structuredClone(result.modifiedArgs ?? toolRequest.args);
      const permitCheck = verifyExecutionPermit(
        result.permit,
        toolRequest.toolName,
        approvedArgs,
        { consume: true }
      );
      if (permitCheck.valid) {
        const prefix =
          result.verdict === 'MODIFY'
            ? `Executed sanitized ${toolRequest.toolName}`
            : `Executed ${toolRequest.toolName}`;
        toolExecution = {
          executed: true,
          permitVerified: true,
          summary: `${prefix} after single-use HMAC-SHA256 permit check (${result.shadowImpact.summary}).`,
        };
      } else {
        toolExecution = {
          executed: false,
          permitVerified: false,
          summary: `Permit verification failed (${permitCheck.code}); tool execution aborted.`,
        };
      }
    } else if (result.verdict === 'ESCALATE') {
      toolExecution = {
        executed: false,
        permitVerified: false,
        summary: `Execution paused: no permit issued; signed approval ticket queued for human sign-off.`,
      };
    } else {
      toolExecution = {
        executed: false,
        permitVerified: false,
        summary: `Execution halted by VeriGate (${result.violatedPolicies.map((p) => p.id).join(', ') || 'BLOCK'}); zero actions ran.`,
      };
    }

    const auditEntry = createAuditEntry({
      head: auditHead,
      id: result.requestId,
      timestamp: result.timestamp,
      sessionId,
      actorRole,
      toolName: toolRequest.toolName,
      verdict: result.verdict,
      riskScore: result.riskScore,
      owaspTag: result.owaspTag,
      policyIds: result.violatedPolicies.map((v) => v.id),
      fastPathLatencyMs: result.fastPathLatencyMs,
      totalLatencyMs: result.totalLatencyMs,
      explanation: result.explanation,
      argsSnapshot: result.modifiedArgs ?? toolRequest.args,
    });

    const approvalRequest =
      result.verdict === 'ESCALATE' ? buildApprovalRequest(toolRequest, result) : undefined;

    return NextResponse.json({
      agent,
      result,
      auditEntry,
      ...(approvalRequest ? { approvalRequest } : {}),
      toolExecution,
    });
  } catch {
    return jsonError(500, 'INTERNAL_ERROR', 'Agent run failed due to an internal error.');
  }
}
