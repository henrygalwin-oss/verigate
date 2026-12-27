import { canonicalJson } from './crypto';
import { VALID_ROLES, VALID_TOOLS } from './policies';
import { extractDomain } from './shadowTwin';
import {
  MAX_CUSTOM_POLICIES,
  type ActorRole,
  type CustomPolicyRule,
  type OwaspTag,
  type ToolCallRequest,
  type ToolName,
} from './types';

const VALID_MATCH_TYPES = ['ARG_CONTAINS', 'DOMAIN_MATCH', 'AMOUNT_GT'] as const;
const VALID_ENFORCEMENTS = ['BLOCK', 'ESCALATE'] as const;
const VALID_OWASP_TAGS: readonly OwaspTag[] = [
  'NONE',
  'ASI01',
  'ASI02',
  'ASI03',
  'ASI04',
  'ASI08',
  'ASI09',
  'ASI10',
];

export interface CustomPolicyViolation {
  id: string;
  name: string;
  reason: string;
  enforcement: 'BLOCK' | 'ESCALATE';
  owaspTag: OwaspTag;
}

export function validateCustomPolicies(
  input: unknown
): { ok: true; rules: CustomPolicyRule[] } | { ok: false; message: string } {
  if (!Array.isArray(input)) {
    return { ok: false, message: 'customPolicies must be an array.' };
  }
  if (input.length > MAX_CUSTOM_POLICIES) {
    return {
      ok: false,
      message: `customPolicies cannot exceed ${MAX_CUSTOM_POLICIES} rules.`,
    };
  }

  const seenIds = new Set<string>();
  const rules: CustomPolicyRule[] = [];

  for (let i = 0; i < input.length; i++) {
    const item = input[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return { ok: false, message: `customPolicies[${i}] must be an object.` };
    }
    const r = item as Record<string, unknown>;

    if (typeof r.id !== 'string' || r.id.trim().length === 0 || r.id.length > 32) {
      return { ok: false, message: `customPolicies[${i}].id must be 1..32 characters.` };
    }
    const id = r.id.trim();
    if (seenIds.has(id)) {
      return { ok: false, message: `Duplicate custom policy id: ${id}.` };
    }
    seenIds.add(id);

    if (typeof r.name !== 'string' || r.name.trim().length === 0 || r.name.length > 64) {
      return { ok: false, message: `${id}: name must be 1..64 characters.` };
    }
    if (typeof r.enabled !== 'boolean') {
      return { ok: false, message: `${id}: enabled must be a boolean.` };
    }
    if (
      typeof r.toolName !== 'string' ||
      (r.toolName !== 'ANY' && !VALID_TOOLS.includes(r.toolName as ToolName))
    ) {
      return { ok: false, message: `${id}: invalid toolName "${String(r.toolName)}".` };
    }
    if (
      typeof r.actorRole !== 'string' ||
      (r.actorRole !== 'ANY' && !VALID_ROLES.includes(r.actorRole as ActorRole))
    ) {
      return { ok: false, message: `${id}: invalid actorRole "${String(r.actorRole)}".` };
    }
    if (
      typeof r.matchType !== 'string' ||
      !(VALID_MATCH_TYPES as readonly string[]).includes(r.matchType)
    ) {
      return { ok: false, message: `${id}: invalid matchType "${String(r.matchType)}".` };
    }
    if (
      typeof r.matchValue !== 'string' ||
      r.matchValue.trim().length === 0 ||
      r.matchValue.length > 256
    ) {
      return { ok: false, message: `${id}: matchValue must be 1..256 characters.` };
    }
    if (r.matchType === 'AMOUNT_GT') {
      const amount = Number(r.matchValue.trim());
      if (!Number.isFinite(amount) || amount < 0) {
        return {
          ok: false,
          message: `${id}: AMOUNT_GT matchValue must be a non-negative finite number.`,
        };
      }
    }
    if (
      typeof r.enforcement !== 'string' ||
      !(VALID_ENFORCEMENTS as readonly string[]).includes(r.enforcement)
    ) {
      return {
        ok: false,
        message: `${id}: enforcement must be "BLOCK" or "ESCALATE".`,
      };
    }
    if (
      typeof r.owaspTag !== 'string' ||
      !VALID_OWASP_TAGS.includes(r.owaspTag as OwaspTag)
    ) {
      return { ok: false, message: `${id}: invalid owaspTag "${String(r.owaspTag)}".` };
    }
    if (typeof r.description !== 'string' || r.description.length > 240) {
      return {
        ok: false,
        message: `${id}: description must be a string up to 240 characters.`,
      };
    }

    rules.push({
      id,
      name: r.name.trim(),
      enabled: r.enabled,
      toolName: r.toolName as ToolName | 'ANY',
      actorRole: r.actorRole as ActorRole | 'ANY',
      matchType: r.matchType as CustomPolicyRule['matchType'],
      matchValue: r.matchValue.trim(),
      enforcement: r.enforcement as CustomPolicyRule['enforcement'],
      owaspTag: r.owaspTag as OwaspTag,
      description: r.description.trim(),
    });
  }

  return { ok: true, rules };
}

function collectDestinationStrings(args: Record<string, unknown>): string[] {
  const keys = ['to', 'cc', 'bcc', 'recipient', 'destination'];
  const out: string[] = [];
  for (const key of keys) {
    const val = args[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      out.push(val.trim());
    } else if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === 'string' && item.trim().length > 0) {
          out.push(item.trim());
        }
      }
    }
  }
  return out;
}

function normalizeDomainTarget(raw: string): string {
  return raw.trim().toLowerCase().replace(/^@+/, '');
}

/**
 * Deterministic <1ms evaluator for user-defined organization policies.
 * Strictly avoids RegExp compilation (zero ReDoS risk) and network calls (zero SSRF risk).
 */
export function evaluateCustomPolicies(
  request: ToolCallRequest,
  customPolicies: CustomPolicyRule[] | undefined
): CustomPolicyViolation[] {
  if (!customPolicies || customPolicies.length === 0) {
    return [];
  }

  const violations: CustomPolicyViolation[] = [];
  const canonicalArgsLower = canonicalJson(request.args).toLowerCase();
  const destinations = collectDestinationStrings(request.args);

  for (const rule of customPolicies) {
    if (!rule.enabled) continue;
    if (rule.toolName !== 'ANY' && rule.toolName !== request.toolName) continue;
    if (rule.actorRole !== 'ANY' && rule.actorRole !== request.actorRole) continue;

    if (rule.matchType === 'ARG_CONTAINS') {
      const needle = rule.matchValue.trim().toLowerCase();
      if (needle.length > 0 && canonicalArgsLower.includes(needle)) {
        violations.push({
          id: rule.id,
          name: rule.name,
          reason:
            rule.description ||
            `Custom rule matched substring "${rule.matchValue}" in ${request.toolName} arguments.`,
          enforcement: rule.enforcement,
          owaspTag: rule.owaspTag,
        });
      }
    } else if (rule.matchType === 'DOMAIN_MATCH') {
      const target = normalizeDomainTarget(rule.matchValue);
      if (target.length === 0) continue;
      const matchedDest = destinations.find((dest) => {
        const domain = extractDomain(dest);
        if (domain) {
          return domain === target || domain.endsWith(`.${target}`);
        }
        const lower = dest.toLowerCase();
        return lower === target || lower.endsWith(`.${target}`);
      });
      if (matchedDest) {
        violations.push({
          id: rule.id,
          name: rule.name,
          reason:
            rule.description ||
            `Destination "${matchedDest}" matches blocked custom domain "${target}".`,
          enforcement: rule.enforcement,
          owaspTag: rule.owaspTag,
        });
      }
    } else if (rule.matchType === 'AMOUNT_GT') {
      const threshold = Number(rule.matchValue.trim());
      if (!Number.isFinite(threshold) || threshold < 0) continue;
      const amount = Number(request.args.amountUsd);
      if (Number.isFinite(amount) && amount > threshold) {
        violations.push({
          id: rule.id,
          name: rule.name,
          reason:
            rule.description ||
            `Amount $${amount.toFixed(2)} exceeds custom rule cap of $${threshold.toFixed(2)}.`,
          enforcement: rule.enforcement,
          owaspTag: rule.owaspTag,
        });
      }
    }
  }

  return violations;
}
