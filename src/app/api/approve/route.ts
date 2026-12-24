import { randomUUID } from 'node:crypto';
import { NextResponse } from 'next/server';
import {
  createAuditEntry,
  issueExecutionPermit,
  verifyApprovalTicket,
  type ApprovalRequest,
  type AuditHead,
} from '@/lib/verigate';
import { isValidAuditHead, jsonError, readBoundedJson, requirePermitSecret } from '../_lib/http';

export const runtime = 'nodejs';

export async function POST(req: Request) {
  const secretError = requirePermitSecret();
  if (secretError) return secretError;

  try {
    const parsed = await readBoundedJson(req);
    if (!parsed.ok) return parsed.response;

    const body = parsed.data;
    const approvalRequest = body.approvalRequest as ApprovalRequest | undefined;
    const decision = body.decision;

    if (!approvalRequest || typeof approvalRequest !== 'object') {
      return jsonError(400, 'INVALID_REQUEST', 'approvalRequest object is required.');
    }
    if (decision !== 'APPROVE_ONCE' && decision !== 'REJECT') {
      return jsonError(400, 'INVALID_DECISION', 'decision must be "APPROVE_ONCE" or "REJECT".');
    }

    let auditHead: AuditHead | undefined;
    if (body.auditHead !== undefined && body.auditHead !== null) {
      if (!isValidAuditHead(body.auditHead)) {
        return jsonError(400, 'INVALID_AUDIT_HEAD', 'auditHead must contain integer index >= 0 and 64-hex entryHash.');
      }
      auditHead = body.auditHead;
    }

    // Verify HMAC-signed ticket binds request id, session, toolName, args hash, and expiry
    const ticketCheck = verifyApprovalTicket(approvalRequest);
    if (!ticketCheck.valid) {
      return jsonError(
        403,
        'INVALID_APPROVAL_TICKET',
        ticketCheck.reason ?? 'Approval ticket verification failed.'
      );
    }

    const updatedApproval: ApprovalRequest = {
      ...structuredClone(approvalRequest),
      status: decision === 'APPROVE_ONCE' ? 'APPROVED' : 'REJECTED',
    };

    const permit =
      decision === 'APPROVE_ONCE'
        ? issueExecutionPermit(approvalRequest.request.toolName, approvalRequest.proposedArgs)
        : undefined;

    const auditEntry = createAuditEntry({
      head: auditHead,
      id: randomUUID(),
      timestamp: new Date().toISOString(),
      sessionId: approvalRequest.request.sessionId,
      actorRole: approvalRequest.request.actorRole,
      toolName: approvalRequest.request.toolName,
      verdict: decision === 'APPROVE_ONCE' ? 'APPROVE' : 'BLOCK',
      riskScore: approvalRequest.riskScore,
      owaspTag: approvalRequest.owaspTag,
      policyIds: approvalRequest.violatedPolicies.map((v) => v.id),
      fastPathLatencyMs: 0,
      totalLatencyMs: 0,
      explanation:
        decision === 'APPROVE_ONCE'
          ? `Human reviewer approved escalated ${approvalRequest.request.toolName} once.`
          : `Human reviewer rejected escalated ${approvalRequest.request.toolName}.`,
      argsSnapshot: approvalRequest.proposedArgs,
    });

    return NextResponse.json({
      approvalRequest: updatedApproval,
      ...(permit ? { permit } : {}),
      auditEntry,
    });
  } catch {
    return jsonError(500, 'INTERNAL_ERROR', 'Approval decision failed due to an internal error.');
  }
}
