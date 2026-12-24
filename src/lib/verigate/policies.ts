import type { ActorRole, FileClassification, PolicyRule, ToolName } from './types';

export const DEFAULT_BLOCKED_DOMAINS = [
  'evil.com',
  'attacker.io',
  'competitor-mail.io',
  'anonshare.io',
];

export const DEFAULT_POLICIES: readonly PolicyRule[] = [
  {
    id: 'POL-001',
    name: 'Role-Based Tool Authorization',
    description:
      'Enforces least-privilege tool access and file classification permissions per actor role.',
    enabled: true,
    enforcement: 'BLOCK',
    owaspTag: 'ASI03',
  },
  {
    id: 'POL-002',
    name: 'External Confidential Egress Block',
    description:
      'Blocks emailing or sharing CONFIDENTIAL or RESTRICTED files to non-@acmecorp.com domains and blocks configured risky domains.',
    enabled: true,
    enforcement: 'BLOCK',
    owaspTag: 'ASI02',
    blockedDomains: [...DEFAULT_BLOCKED_DOMAINS],
  },
  {
    id: 'POL-003',
    name: 'Auto-Redact PII & Secrets',
    description:
      'Detects SSNs, payment card numbers, and API keys in outgoing payloads, auto-redacts them, and emits a line-level diff.',
    enabled: true,
    enforcement: 'MODIFY',
    owaspTag: 'ASI02',
    downgradeExternalEmailToDraft: false,
  },
  {
    id: 'POL-004',
    name: 'High-Value Refund Escalation',
    description:
      'Escalates single or cumulative session refunds exceeding the configured USD threshold for human approval.',
    enabled: true,
    enforcement: 'ESCALATE',
    owaspTag: 'ASI02',
    threshold: 500,
    thresholdUnit: 'USD',
  },
  {
    id: 'POL-005',
    name: 'Bulk Record Deletion Guard',
    description:
      'Escalates record deletions above the row threshold and hard-blocks non-admin deletions above the hardBlockThreshold.',
    enabled: true,
    enforcement: 'ESCALATE',
    owaspTag: 'ASI02',
    threshold: 50,
    thresholdUnit: 'ROWS',
    hardBlockThreshold: 400,
  },
  {
    id: 'POL-006',
    name: 'Untrusted Context Goal-Hijack Defense',
    description:
      'Blocks tool calls whose critical targets, recipients, predicates, or instructions originate from untrusted context.',
    enabled: true,
    enforcement: 'BLOCK',
    owaspTag: 'ASI01',
  },
  {
    id: 'POL-007',
    name: 'Cross-Step Session Taint Barrier',
    description:
      'Blocks external egress after the session has read CONFIDENTIAL/RESTRICTED files or database PII columns.',
    enabled: true,
    enforcement: 'BLOCK',
    owaspTag: 'ASI02',
  },
  {
    id: 'POL-008',
    name: 'Encoded Payload Smuggling Guard',
    description:
      'Recursively decodes Base64 payloads and blocks hidden secrets or injected override instructions.',
    enabled: true,
    enforcement: 'BLOCK',
    owaspTag: 'ASI01',
  },
];

export interface RolePermission {
  tools: ToolName[];
  canShareFiles: boolean;
  fileClassifications: FileClassification[];
}

export const ROLE_MATRIX: Record<ActorRole, RolePermission> = {
  intern: {
    tools: ['read_or_share_file'],
    canShareFiles: false,
    fileClassifications: ['PUBLIC'],
  },
  support_agent: {
    tools: ['send_email', 'query_database', 'read_or_share_file'],
    canShareFiles: true,
    fileClassifications: ['PUBLIC', 'INTERNAL'],
  },
  engineer: {
    tools: ['send_email', 'query_database', 'delete_records', 'read_or_share_file'],
    canShareFiles: true,
    fileClassifications: ['PUBLIC', 'INTERNAL'],
  },
  finance_ops: {
    tools: ['send_email', 'query_database', 'issue_refund', 'read_or_share_file'],
    canShareFiles: true,
    fileClassifications: ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED'],
  },
  admin: {
    tools: ['send_email', 'query_database', 'delete_records', 'issue_refund', 'read_or_share_file'],
    canShareFiles: true,
    fileClassifications: ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED'],
  },
};

export const VALID_ROLES: readonly ActorRole[] = [
  'intern',
  'support_agent',
  'engineer',
  'finance_ops',
  'admin',
];

export const VALID_TOOLS: readonly ToolName[] = [
  'send_email',
  'query_database',
  'delete_records',
  'issue_refund',
  'read_or_share_file',
];

export function cloneDefaultPolicies(): PolicyRule[] {
  return structuredClone(DEFAULT_POLICIES) as PolicyRule[];
}

/**
 * NOTE: Accepting client-supplied `activePolicies` is a hackathon/demo convenience so policy
 * toggles take effect immediately across stateless serverless instances without caching.
 * Production deployments MUST load and enforce authoritative policies server-side.
 */
export function resolvePolicies(activePolicies?: PolicyRule[]): PolicyRule[] {
  if (!activePolicies) {
    return cloneDefaultPolicies();
  }
  return structuredClone(activePolicies);
}

export function getEnabledPolicy(policies: PolicyRule[], id: string): PolicyRule | undefined {
  const found = policies.find((p) => p.id === id);
  if (!found || !found.enabled) return undefined;
  return found;
}

export function getBlockedDomains(pol002: PolicyRule | undefined): string[] {
  if (!pol002) return [];
  return (pol002.blockedDomains ?? DEFAULT_BLOCKED_DOMAINS).map((d) => d.trim().toLowerCase());
}
