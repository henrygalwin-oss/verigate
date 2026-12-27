import { NextResponse } from 'next/server';
import {
  buildApprovalRequest,
  createAuditEntry,
  validateCustomPolicies,
  validateToolCallRequest,
  verifyToolCall,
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
} from '../_lib/http';

export const runtime = 'nodejs';

export async function POST(req: Request) {
  const secretError = requirePermitSecret();
  if (secretError) return secretError;

  try {
    const parsed = await readBoundedJson(req);
    if (!parsed.ok) return parsed.response;

    const body = parsed.data;
    const validation = validateToolCallRequest(body);
    if (!validation.valid) {
      return jsonError(400, 'INVALID_REQUEST', validation.message ?? 'Invalid tool call request.');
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

    let mode: 'deterministic' | 'live' | undefined;
    if (body.mode !== undefined) {
      if (body.mode !== 'deterministic' && body.mode !== 'live') {
        return jsonError(400, 'INVALID_MODE', 'mode must be "deterministic" or "live".');
      }
      mode = body.mode;
    }

    const toolRequest: ToolCallRequest = {
      id: typeof body.id === 'string' ? body.id : undefined,
      sessionId: body.sessionId as string,
      actorRole: body.actorRole as ToolCallRequest['actorRole'],
      userObjective: body.userObjective as string,
      untrustedContext: typeof body.untrustedContext === 'string' ? body.untrustedContext : undefined,
      toolName: body.toolName as ToolCallRequest['toolName'],
      args: body.args as Record<string, unknown>,
      sessionTaints: Array.isArray(body.sessionTaints) ? (body.sessionTaints as string[]) : undefined,
      sessionRefundTotalUsd:
        typeof body.sessionRefundTotalUsd === 'number' ? body.sessionRefundTotalUsd : undefined,
      activePolicies: body.activePolicies as PolicyRule[] | undefined,
      useLiveJudge: typeof body.useLiveJudge === 'boolean' ? body.useLiveJudge : undefined,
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

    const auditEntry = createAuditEntry({
      head: auditHead,
      id: result.requestId,
      timestamp: result.timestamp,
      sessionId: toolRequest.sessionId,
      actorRole: toolRequest.actorRole,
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
      result,
      auditEntry,
      ...(approvalRequest ? { approvalRequest } : {}),
    });
  } catch {
    return jsonError(500, 'INTERNAL_ERROR', 'Verification failed due to an internal error.');
  }
}
