import { randomUUID } from 'node:crypto';
import { NextResponse } from 'next/server';
import {
  createAuditEntry,
  VALID_ROLES,
  type ActorRole,
  type AuditHead,
} from '@/lib/verigate';
import { isValidAuditHead, jsonError, readBoundedJson } from '../../_lib/http';

export const runtime = 'nodejs';

export async function POST(req: Request) {
  try {
    const parsed = await readBoundedJson(req);
    if (!parsed.ok) return parsed.response;

    const body = parsed.data;
    if (typeof body.sessionId !== 'string' || body.sessionId.trim().length === 0) {
      return jsonError(400, 'INVALID_REQUEST', 'sessionId must be a non-empty string.');
    }

    const actorRole: ActorRole =
      typeof body.actorRole === 'string' && VALID_ROLES.includes(body.actorRole as ActorRole)
        ? (body.actorRole as ActorRole)
        : 'admin';

    let auditHead: AuditHead | undefined;
    if (body.auditHead !== undefined && body.auditHead !== null) {
      if (!isValidAuditHead(body.auditHead)) {
        return jsonError(
          400,
          'INVALID_AUDIT_HEAD',
          'auditHead must contain integer index >= 0 and 64-hex entryHash.'
        );
      }
      auditHead = body.auditHead;
    }

    const sessionId = body.sessionId.trim();
    const auditEntry = createAuditEntry({
      head: auditHead,
      id: randomUUID(),
      timestamp: new Date().toISOString(),
      sessionId,
      actorRole,
      toolName: 'query_database',
      verdict: 'APPROVE',
      riskScore: 0,
      owaspTag: 'ASI10',
      policyIds: ['SYS-CB'],
      fastPathLatencyMs: 0,
      totalLatencyMs: 0,
      explanation: `OPERATOR_UNFREEZE: Manual operator unfreeze cleared quarantine and reset consecutive block streak for session "${sessionId}".`,
      argsSnapshot: {
        action: 'OPERATOR_UNFREEZE',
        sessionId,
        previousStatus: 'QUARANTINED',
        newStatus: 'ACTIVE',
      },
    });

    return NextResponse.json({ auditEntry });
  } catch {
    return jsonError(500, 'INTERNAL_ERROR', 'Failed to record operator unfreeze event.');
  }
}
