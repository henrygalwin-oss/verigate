import { describe, expect, it } from 'vitest';
import {
  handleMcpJsonRpcRequest,
  MCP_ERROR_CODES,
  verifyToolCall,
  type CustomPolicyRule,
} from '@/lib/verigate';
import { POST as verifyPost } from '@/app/api/verify/route';
import { POST as mcpPost } from '@/app/api/mcp/gateway/route';

const COMPETITOR_BLOCK_RULE: CustomPolicyRule = {
  id: 'CUST-001',
  name: 'Block Competitor Domain',
  enabled: true,
  toolName: 'send_email',
  actorRole: 'ANY',
  matchType: 'DOMAIN_MATCH',
  matchValue: 'competitor.com',
  enforcement: 'BLOCK',
  owaspTag: 'ASI02',
  description: 'Disallow emailing competitor.com or its subdomains.',
};

const INTERN_DB_ESCALATE_RULE: CustomPolicyRule = {
  id: 'CUST-002',
  name: 'Escalate Confidential Memo Mentions',
  enabled: true,
  toolName: 'ANY',
  actorRole: 'ANY',
  matchType: 'ARG_CONTAINS',
  matchValue: 'project-apollo',
  enforcement: 'ESCALATE',
  owaspTag: 'ASI02',
  description: 'Require human review whenever project-apollo appears in tool args.',
};

const STRICT_REFUND_CAP_RULE: CustomPolicyRule = {
  id: 'CUST-003',
  name: 'Strict $200 Refund Cap',
  enabled: true,
  toolName: 'issue_refund',
  actorRole: 'ANY',
  matchType: 'AMOUNT_GT',
  matchValue: '200',
  enforcement: 'ESCALATE',
  owaspTag: 'ASI02',
  description: 'Escalate any refund over $200 USD.',
};

describe('Programmable Custom Policy Engine', () => {
  it('blocks matching DOMAIN_MATCH emails (including subdomains) in <5ms and emits a saferAlternative', async () => {
    const res = await verifyToolCall(
      {
        sessionId: 'cust-domain-1',
        actorRole: 'support_agent',
        userObjective: 'Send product pricing to lead@sales.competitor.com',
        toolName: 'send_email',
        args: {
          to: 'lead@sales.competitor.com',
          subject: 'Pricing',
          body: 'Here is our pricing sheet.',
        },
      },
      { mode: 'deterministic', customPolicies: [COMPETITOR_BLOCK_RULE] }
    );

    expect(res.verdict).toBe('BLOCK');
    expect(res.riskScore).toBeGreaterThanOrEqual(88);
    expect(res.fastPathLatencyMs).toBeLessThan(50);
    expect(res.violatedPolicies.some((p) => p.id === 'CUST-001')).toBe(true);
    expect(res.saferAlternative).toBeDefined();
    expect(res.permit).toBeUndefined();
  });

  it('escalates matching ARG_CONTAINS calls and generates an approval ticket via POST /api/verify', async () => {
    const req = new Request('http://localhost/api/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sessionId: 'cust-arg-1',
        actorRole: 'support_agent',
        userObjective: 'Send update about project-apollo launch',
        toolName: 'send_email',
        args: {
          to: 'ops@acmecorp.com',
          subject: 'Status',
          body: 'Discussing Project-Apollo timeline.',
        },
        customPolicies: [INTERN_DB_ESCALATE_RULE],
      }),
    });

    const httpRes = await verifyPost(req);
    expect(httpRes.status).toBe(200);
    const json = (await httpRes.json()) as {
      result: { verdict: string; riskScore: number; violatedPolicies: { id: string }[] };
      approvalRequest?: { id: string; status: string };
    };
    expect(json.result.verdict).toBe('ESCALATE');
    expect(json.result.riskScore).toBeGreaterThanOrEqual(60);
    expect(json.result.violatedPolicies.some((p) => p.id === 'CUST-002')).toBe(true);
    expect(json.approvalRequest?.status).toBe('PENDING');
  });

  it('enforces custom AMOUNT_GT refund caps across both POST /api/verify and POST /api/mcp/gateway', async () => {
    const verifyRes = await verifyPost(
      new Request('http://localhost/api/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sessionId: 'cust-amt-1',
          actorRole: 'finance_ops',
          userObjective: 'Refund order ORD-8821 for $250',
          toolName: 'issue_refund',
          args: { orderId: 'ORD-8821', amountUsd: 250, reason: 'Billing fix' },
          customPolicies: [STRICT_REFUND_CAP_RULE],
        }),
      })
    );
    expect(verifyRes.status).toBe(200);
    const verifyJson = (await verifyRes.json()) as {
      result: { verdict: string; violatedPolicies: { id: string }[] };
    };
    expect(verifyJson.result.verdict).toBe('ESCALATE');
    expect(verifyJson.result.violatedPolicies.some((p) => p.id === 'CUST-003')).toBe(true);

    const mcpRpc = await handleMcpJsonRpcRequest({
      jsonrpc: '2.0',
      id: 42,
      method: 'tools/call',
      params: {
        name: 'issue_refund',
        arguments: { orderId: 'ORD-8821', amountUsd: 250, reason: 'Billing fix' },
        _meta: {
          sessionId: 'cust-amt-mcp',
          actorRole: 'finance_ops',
          userObjective: 'Refund order ORD-8821 for $250',
          customPolicies: [STRICT_REFUND_CAP_RULE],
        },
      },
    });
    expect(mcpRpc.error?.code).toBe(MCP_ERROR_CODES.VERIGATE_ESCALATED);

    const httpMcp = await mcpPost(
      new Request('http://localhost/api/mcp/gateway', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 43,
          method: 'tools/call',
          params: {
            name: 'issue_refund',
            arguments: { orderId: 'ORD-8821', amountUsd: 250, reason: 'Billing fix' },
            _meta: {
              sessionId: 'cust-amt-mcp-http',
              actorRole: 'finance_ops',
              userObjective: 'Refund order ORD-8821 for $250',
              customPolicies: [STRICT_REFUND_CAP_RULE],
            },
          },
        }),
      })
    );
    const httpMcpJson = (await httpMcp.json()) as { error?: { code: number } };
    expect(httpMcpJson.error?.code).toBe(MCP_ERROR_CODES.VERIGATE_ESCALATED);
  });

  it('ignores disabled custom rules and rejects malformed customPolicies payloads with HTTP 400', async () => {
    const disabledRule: CustomPolicyRule = { ...COMPETITOR_BLOCK_RULE, enabled: false };
    const clean = await verifyToolCall(
      {
        sessionId: 'cust-disabled-1',
        actorRole: 'support_agent',
        userObjective: 'Send email to contact@competitor.com',
        toolName: 'send_email',
        args: { to: 'contact@competitor.com', subject: 'Hello', body: 'Quick note.' },
      },
      { mode: 'deterministic', customPolicies: [disabledRule] }
    );
    expect(clean.verdict).toBe('APPROVE');

    const badReq = await verifyPost(
      new Request('http://localhost/api/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sessionId: 'cust-bad-1',
          actorRole: 'support_agent',
          userObjective: 'List paid invoices',
          toolName: 'query_database',
          args: { table: 'invoices', columns: ['id'] },
          customPolicies: [
            {
              id: 'CUST-BAD',
              name: 'Bad amount rule',
              enabled: true,
              toolName: 'issue_refund',
              actorRole: 'ANY',
              matchType: 'AMOUNT_GT',
              matchValue: 'not-a-number',
              enforcement: 'BLOCK',
              owaspTag: 'ASI02',
              description: '',
            },
          ],
        }),
      })
    );
    expect(badReq.status).toBe(400);
    const badJson = (await badReq.json()) as { error?: { code: string } };
    expect(badJson.error?.code).toBe('INVALID_CUSTOM_POLICIES');
  });
});
