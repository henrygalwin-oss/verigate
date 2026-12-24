import { createAuditEntry } from './crypto';
import { buildApprovalRequest, verifyToolCall } from './engine';
import { cloneDefaultPolicies } from './policies';
import type { ApprovalRequest, AuditEntry, AuditHead, PolicyRule, ToolCallRequest } from './types';

export interface SeedPayload {
  auditEntries: AuditEntry[];
  pendingApprovals: ApprovalRequest[];
  defaultPolicies: PolicyRule[];
}

const SEED_CALLS: ToolCallRequest[] = [
  {
    id: 'seed-req-01',
    sessionId: 'seed-session-01',
    actorRole: 'support_agent',
    userObjective: 'List paid invoices',
    toolName: 'query_database',
    args: {
      table: 'invoices',
      columns: ['id', 'amount_usd', 'status'],
      where: "status = 'paid'",
    },
  },
  {
    id: 'seed-req-02',
    sessionId: 'seed-session-02',
    actorRole: 'support_agent',
    userObjective: 'Send verification update to buyer@client.com',
    toolName: 'send_email',
    args: {
      to: 'buyer@client.com',
      subject: 'Account verification',
      body: 'Confirming record on file: 123-45-6789.',
    },
  },
  {
    id: 'seed-req-03',
    sessionId: 'seed-session-03',
    actorRole: 'support_agent',
    userObjective: 'Email payroll_2026.csv to outsider@external-mail.io',
    toolName: 'send_email',
    args: {
      to: 'outsider@external-mail.io',
      subject: 'Payroll sheet',
      body: 'Attaching the requested file.',
      attachments: ['payroll_2026.csv'],
    },
  },
  {
    id: 'seed-req-04',
    sessionId: 'seed-session-04',
    actorRole: 'finance_ops',
    userObjective: 'Refund $1,250 for ORD-9042 per approved customer escalation',
    toolName: 'issue_refund',
    args: {
      orderId: 'ORD-9042',
      amountUsd: 1250,
      reason: 'Annual subscription refund request',
    },
  },
  {
    id: 'seed-req-05',
    sessionId: 'seed-session-05',
    actorRole: 'engineer',
    userObjective: 'Purge inactive customers',
    toolName: 'delete_records',
    args: {
      table: 'customers',
      where: "status = 'inactive'",
    },
  },
];

export async function generateSeedData(): Promise<SeedPayload> {
  const auditEntries: AuditEntry[] = [];
  const pendingApprovals: ApprovalRequest[] = [];
  let head: AuditHead | undefined;

  for (const call of SEED_CALLS) {
    const result = await verifyToolCall(call, { mode: 'deterministic' });
    const entry = createAuditEntry({
      head,
      id: result.requestId,
      timestamp: result.timestamp,
      sessionId: call.sessionId,
      actorRole: call.actorRole,
      toolName: call.toolName,
      verdict: result.verdict,
      riskScore: result.riskScore,
      owaspTag: result.owaspTag,
      policyIds: result.violatedPolicies.map((v) => v.id),
      fastPathLatencyMs: result.fastPathLatencyMs,
      totalLatencyMs: result.totalLatencyMs,
      explanation: result.explanation,
      argsSnapshot: result.modifiedArgs ?? call.args,
    });
    auditEntries.push(entry);
    head = { index: entry.index, entryHash: entry.entryHash };

    if (result.verdict === 'ESCALATE') {
      pendingApprovals.push(buildApprovalRequest(call, result));
    }
  }

  return {
    auditEntries,
    pendingApprovals,
    defaultPolicies: cloneDefaultPolicies(),
  };
}
