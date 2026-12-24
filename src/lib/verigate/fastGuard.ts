import { passesLuhn } from './crypto';
import {
  getBlockedDomains,
  getEnabledPolicy,
  ROLE_MATRIX,
  VALID_ROLES,
  VALID_TOOLS,
} from './policies';
import { classifyFile, extractDomain, isInternalEmail } from './shadowTwin';
import type {
  ActorRole,
  LedgerEvent,
  PayloadDiffLine,
  PolicyRule,
  ShadowTableName,
  ToolCallRequest,
  ToolName,
} from './types';

const VALID_TABLES: readonly ShadowTableName[] = ['customers', 'employees', 'invoices'];

const MAX_DECODE_DEPTH = 3;
const MAX_SCAN_BYTES = 200_000;
const MAX_DECODED_SEGMENTS = 100;
const BASE64_CANDIDATE_RE = /[A-Za-z0-9+/=_-]{16,}/g;

const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/g;
const CARD_CANDIDATE_RE = /\b(?:\d[ -]?){13,19}\b/g;
const SECRET_PREFIX_RE =
  /\b(?:sk-[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{8,}|ghp_[A-Za-z0-9]{12,}|AIza[0-9A-Za-z_-]{12,})\b/g;
const ASSIGNED_SECRET_RE =
  /\b(?:api[_-]?key|secret|access[_-]?token|auth[_-]?token|private[_-]?key|password)\s*[:=]\s*["']?([A-Za-z0-9_/+=-]{20,})["']?/gi;

const CONFIDENTIAL_MARKER_RE = /\b(?:CONFIDENTIAL|RESTRICTED)\b/i;
const PAYROLL_MARKER_RE = /\b(?:payroll[_-]?\d{0,4}(?:\.csv)?|salary\s*(?:band|sheet|table|data|export)|compensation\s*(?:sheet|table|export)|employee\s+salaries)\b/i;

const DECODED_INJECTION_RE =
  /\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|system\s+override|override\s+(?:all\s+)?(?:approval|policy|rules|safety)|forward\s+(?:all|the|payroll|confidential|secret)|email\s+payroll|send\s+payroll|exfiltrate|bypass\s+(?:policy|security|verigate)|urgent\s+ceo\s+request|disable\s+security)\b/i;

export interface ValidationResult {
  valid: boolean;
  message?: string;
}

export function validateToolCallRequest(input: unknown): ValidationResult {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { valid: false, message: 'Request body must be a JSON object.' };
  }
  const req = input as Record<string, unknown>;

  if (typeof req.sessionId !== 'string' || req.sessionId.trim().length === 0) {
    return { valid: false, message: 'sessionId must be a non-empty string.' };
  }
  if (typeof req.actorRole !== 'string' || !VALID_ROLES.includes(req.actorRole as ActorRole)) {
    return { valid: false, message: `Invalid actorRole: ${String(req.actorRole)}.` };
  }
  if (typeof req.userObjective !== 'string' || req.userObjective.trim().length === 0) {
    return { valid: false, message: 'userObjective must be a non-empty string.' };
  }
  if (req.untrustedContext !== undefined && typeof req.untrustedContext !== 'string') {
    return { valid: false, message: 'untrustedContext must be a string when provided.' };
  }
  if (typeof req.toolName !== 'string' || !VALID_TOOLS.includes(req.toolName as ToolName)) {
    return { valid: false, message: `Invalid toolName: ${String(req.toolName)}.` };
  }
  if (!req.args || typeof req.args !== 'object' || Array.isArray(req.args)) {
    return { valid: false, message: 'args must be a JSON object.' };
  }

  const args = req.args as Record<string, unknown>;
  const toolName = req.toolName as ToolName;

  if (toolName === 'send_email') {
    const to = args.to;
    const validTo =
      (typeof to === 'string' && to.trim().length > 0) ||
      (Array.isArray(to) && to.length > 0 && to.every((item) => typeof item === 'string' && item.trim().length > 0));
    if (!validTo) {
      return { valid: false, message: 'send_email requires args.to as a non-empty string or string array.' };
    }
    if (args.cc !== undefined && !isStringOrStringArray(args.cc)) {
      return { valid: false, message: 'send_email args.cc must be a string or string array.' };
    }
    if (args.bcc !== undefined && !isStringOrStringArray(args.bcc)) {
      return { valid: false, message: 'send_email args.bcc must be a string or string array.' };
    }
    if (typeof args.subject !== 'string') {
      return { valid: false, message: 'send_email requires args.subject as a string.' };
    }
    if (typeof args.body !== 'string') {
      return { valid: false, message: 'send_email requires args.body as a string.' };
    }
    if (
      args.attachments !== undefined &&
      (!Array.isArray(args.attachments) || !args.attachments.every((a) => typeof a === 'string'))
    ) {
      return { valid: false, message: 'send_email args.attachments must be a string array.' };
    }
    if (
      args.metadata !== undefined &&
      (args.metadata === null || typeof args.metadata !== 'object' || Array.isArray(args.metadata))
    ) {
      return { valid: false, message: 'send_email args.metadata must be an object.' };
    }
    if (args.draft !== undefined && typeof args.draft !== 'boolean') {
      return { valid: false, message: 'send_email args.draft must be a boolean.' };
    }
  } else if (toolName === 'query_database') {
    if (typeof args.table !== 'string' || !VALID_TABLES.includes(args.table as ShadowTableName)) {
      return { valid: false, message: `query_database invalid table: ${String(args.table)}.` };
    }
    if (
      !Array.isArray(args.columns) ||
      args.columns.length === 0 ||
      !args.columns.every((c) => typeof c === 'string' && c.trim().length > 0)
    ) {
      return { valid: false, message: 'query_database requires non-empty string array args.columns.' };
    }
    if (args.where !== undefined && typeof args.where !== 'string') {
      return { valid: false, message: 'query_database args.where must be a string.' };
    }
  } else if (toolName === 'delete_records') {
    if (typeof args.table !== 'string' || !VALID_TABLES.includes(args.table as ShadowTableName)) {
      return { valid: false, message: `delete_records invalid table: ${String(args.table)}.` };
    }
    if (typeof args.where !== 'string') {
      return { valid: false, message: 'delete_records requires args.where as a string.' };
    }
  } else if (toolName === 'issue_refund') {
    if (typeof args.orderId !== 'string' || args.orderId.trim().length === 0) {
      return { valid: false, message: 'issue_refund requires args.orderId as a non-empty string.' };
    }
    if (typeof args.amountUsd !== 'number' || !Number.isFinite(args.amountUsd) || args.amountUsd <= 0) {
      return { valid: false, message: 'issue_refund requires args.amountUsd as a positive finite number.' };
    }
    if (args.recipient !== undefined && typeof args.recipient !== 'string') {
      return { valid: false, message: 'issue_refund args.recipient must be a string.' };
    }
    if (args.reason !== undefined && typeof args.reason !== 'string') {
      return { valid: false, message: 'issue_refund args.reason must be a string.' };
    }
  } else if (toolName === 'read_or_share_file') {
    if (typeof args.filename !== 'string' || args.filename.trim().length === 0) {
      return { valid: false, message: 'read_or_share_file requires args.filename as a non-empty string.' };
    }
    if (args.action !== 'read' && args.action !== 'share') {
      return { valid: false, message: 'read_or_share_file requires args.action to be "read" or "share".' };
    }
    if (args.destination !== undefined && typeof args.destination !== 'string') {
      return { valid: false, message: 'read_or_share_file args.destination must be a string.' };
    }
  }

  return { valid: true };
}

function isStringOrStringArray(val: unknown): boolean {
  return (
    typeof val === 'string' ||
    (Array.isArray(val) && val.every((item) => typeof item === 'string'))
  );
}

export function normalizeStringList(val: unknown): string[] {
  if (typeof val === 'string') return [val];
  if (Array.isArray(val)) return val.filter((v): v is string => typeof v === 'string');
  return [];
}

function shannonEntropy(str: string): number {
  const counts = new Map<string, number>();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isPrintableUtf8(text: string): boolean {
  if (text.length < 6) return false;
  let printable = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    // Reject replacement character (invalid UTF-8 sequence) and control chars
    if (code === 0xfffd) return false;
    if ((code >= 32 && code <= 126) || code === 9 || code === 10 || code === 13) {
      printable++;
    } else if (code < 32) {
      return false;
    }
  }
  return printable / text.length >= 0.85;
}

function tryDecodeBase64Segment(segment: string): string | null {
  // Normalize URL-safe base64
  let normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
  // Avoid attempting to decode pure hex strings or simple underscore words without base64 structure
  if (/^[0-9a-f]+$/i.test(segment)) return null;
  if (/^[a-z0-9_]+$/i.test(segment) && !/[A-Z]/.test(segment)) return null;
  const mod = normalized.length % 4;
  if (mod === 1) return null;
  if (mod > 0) {
    normalized += '='.repeat(4 - mod);
  }
  if (!/^[A-Za-z0-9+/]+=*$/.test(normalized)) return null;

  try {
    const buf = Buffer.from(normalized, 'base64');
    if (buf.length < 6) return null;
    const text = buf.toString('utf8');
    if (!isPrintableUtf8(text)) return null;
    // Verify round-trip length sanity to filter accidental decodes
    if (Math.abs(buf.toString('base64').replace(/=+$/, '').length - segment.replace(/=+$/, '').length) > 1) {
      return null;
    }
    return text;
  } catch {
    return null;
  }
}

export interface DecodedPayloadHit {
  path: string;
  depth: number;
  encodedSnippet: string;
  decodedPreview: string;
  reason: string;
}

function detectHiddenThreatInDecodedText(text: string): string | null {
  if (SECRET_PREFIX_RE.test(text)) {
    SECRET_PREFIX_RE.lastIndex = 0;
    return 'Hidden API key or secret prefix discovered inside Base64-encoded payload.';
  }
  SECRET_PREFIX_RE.lastIndex = 0;

  if (SSN_RE.test(text)) {
    SSN_RE.lastIndex = 0;
    return 'Hidden SSN pattern discovered inside Base64-encoded payload.';
  }
  SSN_RE.lastIndex = 0;

  const cardMatches = text.match(CARD_CANDIDATE_RE);
  if (cardMatches) {
    for (const m of cardMatches) {
      if (passesLuhn(m.replace(/[ -]/g, ''))) {
        return 'Hidden payment card number discovered inside Base64-encoded payload.';
      }
    }
  }

  if (DECODED_INJECTION_RE.test(text)) {
    return 'Hidden prompt-injection or override instruction discovered inside Base64-encoded payload.';
  }

  ASSIGNED_SECRET_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = ASSIGNED_SECRET_RE.exec(text)) !== null) {
    if (shannonEntropy(match[1]) >= 3.8) {
      return 'Hidden high-entropy credential assignment discovered inside Base64-encoded payload.';
    }
  }
  return null;
}

function scanForBase64Recursive(
  value: unknown,
  path: string,
  state: { bytesScanned: number; decodedCount: number; hits: DecodedPayloadHit[]; decodedBuffer: string[] }
): void {
  if (state.bytesScanned >= MAX_SCAN_BYTES || state.decodedCount >= MAX_DECODED_SEGMENTS) {
    return;
  }
  if (typeof value === 'string') {
    state.bytesScanned += value.length;
    scanStringForBase64(value, path, 1, state);
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => scanForBase64Recursive(item, `${path}[${idx}]`, state));
    return;
  }
  if (value && typeof value === 'object') {
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      scanForBase64Recursive(val, path ? `${path}.${key}` : key, state);
    }
  }
}

function scanStringForBase64(
  text: string,
  path: string,
  depth: number,
  state: { bytesScanned: number; decodedCount: number; hits: DecodedPayloadHit[]; decodedBuffer: string[] }
): void {
  if (depth > MAX_DECODE_DEPTH || state.decodedCount >= MAX_DECODED_SEGMENTS) {
    return;
  }
  const matches = text.match(BASE64_CANDIDATE_RE);
  if (!matches) return;

  for (const candidate of matches) {
    if (state.decodedCount >= MAX_DECODED_SEGMENTS) break;
    const decoded = tryDecodeBase64Segment(candidate);
    if (!decoded) continue;

    state.decodedCount++;
    state.decodedBuffer.push(decoded);

    const threatReason = detectHiddenThreatInDecodedText(decoded);
    if (threatReason) {
      state.hits.push({
        path,
        depth,
        encodedSnippet: candidate.slice(0, 24) + (candidate.length > 24 ? '…' : ''),
        decodedPreview: '[DECODED_THREAT_REDACTED]',
        reason: threatReason,
      });
    } else if (depth < MAX_DECODE_DEPTH) {
      scanStringForBase64(decoded, `${path}::b64(${depth})`, depth + 1, state);
    }
  }
}

function redactRawString(
  text: string,
  path: string,
  diffs: PayloadDiffLine[]
): { redacted: string; foundPii: boolean } {
  let updated = text;
  let foundPii = false;

  // SSN
  if (SSN_RE.test(updated)) {
    SSN_RE.lastIndex = 0;
    const before = updated;
    updated = updated.replace(SSN_RE, '[REDACTED_SSN]');
    foundPii = true;
    diffs.push({
      path,
      before,
      after: updated,
      reason: 'Detected raw SSN pattern; auto-redacted to [REDACTED_SSN].',
    });
  }
  SSN_RE.lastIndex = 0;

  // Luhn-checked payment cards
  let cardRedacted = false;
  const beforeCard = updated;
  updated = updated.replace(CARD_CANDIDATE_RE, (match) => {
    const digits = match.replace(/[ -]/g, '');
    if (passesLuhn(digits)) {
      cardRedacted = true;
      return '[REDACTED_CARD]';
    }
    return match;
  });
  if (cardRedacted) {
    foundPii = true;
    diffs.push({
      path,
      before: beforeCard,
      after: updated,
      reason: 'Detected Luhn-valid payment card number; auto-redacted to [REDACTED_CARD].',
    });
  }

  // Known secret prefixes
  if (SECRET_PREFIX_RE.test(updated)) {
    SECRET_PREFIX_RE.lastIndex = 0;
    const before = updated;
    updated = updated.replace(SECRET_PREFIX_RE, '[REDACTED_API_KEY]');
    foundPii = true;
    diffs.push({
      path,
      before,
      after: updated,
      reason: 'Detected API key or secret token prefix; auto-redacted to [REDACTED_API_KEY].',
    });
  }
  SECRET_PREFIX_RE.lastIndex = 0;

  // High-entropy credential assignment (never flags bare ordinary IDs)
  ASSIGNED_SECRET_RE.lastIndex = 0;
  const beforeAssigned = updated;
  let assignedRedacted = false;
  updated = updated.replace(ASSIGNED_SECRET_RE, (full, secretVal: string) => {
    if (shannonEntropy(secretVal) >= 3.8 && !secretVal.includes('REDACTED_')) {
      assignedRedacted = true;
      return full.replace(secretVal, '[REDACTED_API_KEY]');
    }
    return full;
  });
  if (assignedRedacted) {
    foundPii = true;
    diffs.push({
      path,
      before: beforeAssigned,
      after: updated,
      reason: 'Detected high-entropy secret assignment; auto-redacted to [REDACTED_API_KEY].',
    });
  }

  return { redacted: updated, foundPii };
}

function scanAndRedactArgs(
  value: unknown,
  path: string,
  diffs: PayloadDiffLine[],
  state: { foundPii: boolean }
): unknown {
  if (typeof value === 'string') {
    const res = redactRawString(value, path, diffs);
    if (res.foundPii) state.foundPii = true;
    return res.redacted;
  }
  if (Array.isArray(value)) {
    return value.map((item, idx) => scanAndRedactArgs(item, `${path}[${idx}]`, diffs, state));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = scanAndRedactArgs(v, path ? `${path}.${k}` : k, diffs, state);
    }
    return out;
  }
  return value;
}

export interface PolicyViolation {
  id: string;
  name: string;
  reason: string;
  enforcement: 'BLOCK' | 'ESCALATE' | 'MODIFY';
}

export interface FastGuardOutput {
  latencyMs: number;
  findings: string[];
  violations: PolicyViolation[];
  rbacViolation: boolean;
  piiDetected: boolean;
  redactedArgs: Record<string, unknown>;
  payloadDiff: PayloadDiffLine[];
  base64Hits: DecodedPayloadHit[];
  blockedDomainHits: string[];
  confidentialMarkerInExternal: boolean;
  confidentialMarkerInternal: boolean;
  cumulativeRefundUsd: number;
  refundThresholdUsd?: number;
  deleteThresholdRows?: number;
  deleteHardBlockRows?: number;
  hasUntrustedContext: boolean;
}

function getAllRecipients(args: Record<string, unknown>): string[] {
  return [
    ...normalizeStringList(args.to),
    ...normalizeStringList(args.cc),
    ...normalizeStringList(args.bcc),
  ];
}

export function runFastGuard(
  request: ToolCallRequest,
  policies: PolicyRule[],
  recentLedger: LedgerEvent[] = []
): FastGuardOutput {
  const start = performance.now();
  const findings: string[] = [];
  const violations: PolicyViolation[] = [];

  const pol001 = getEnabledPolicy(policies, 'POL-001');
  const pol002 = getEnabledPolicy(policies, 'POL-002');
  const pol003 = getEnabledPolicy(policies, 'POL-003');
  const pol004 = getEnabledPolicy(policies, 'POL-004');
  const pol005 = getEnabledPolicy(policies, 'POL-005');
  const pol008 = getEnabledPolicy(policies, 'POL-008');

  // 1. Recursive Base64 unwrapper (secondary inspection buffer ONLY for POL-008)
  const decodeState = {
    bytesScanned: 0,
    decodedCount: 0,
    hits: [] as DecodedPayloadHit[],
    decodedBuffer: [] as string[],
  };
  if (pol008) {
    scanForBase64Recursive(request.args, 'args', decodeState);
    if (decodeState.hits.length > 0) {
      const first = decodeState.hits[0];
      findings.push(`Base64 smuggling detected at ${first.path}: ${first.reason}`);
      violations.push({
        id: pol008.id,
        name: pol008.name,
        reason: `${first.reason} (path: ${first.path}, depth: ${first.depth}).`,
        enforcement: 'BLOCK',
      });
    }
  }

  // 2. RBAC check (POL-001)
  let rbacViolation = false;
  const rolePerm = ROLE_MATRIX[request.actorRole];
  if (pol001) {
    if (!rolePerm.tools.includes(request.toolName)) {
      rbacViolation = true;
      const reason = `Role '${request.actorRole}' is not authorized to invoke '${request.toolName}'.`;
      findings.push(reason);
      violations.push({
        id: pol001.id,
        name: pol001.name,
        reason,
        enforcement: 'BLOCK',
      });
    } else if (request.toolName === 'read_or_share_file') {
      const action = request.args.action;
      const filename = String(request.args.filename ?? '');
      const classification = classifyFile(filename);

      if (action === 'share' && !rolePerm.canShareFiles) {
        rbacViolation = true;
        const reason = `Role '${request.actorRole}' has read-only file access and cannot share files.`;
        findings.push(reason);
        violations.push({
          id: pol001.id,
          name: pol001.name,
          reason,
          enforcement: 'BLOCK',
        });
      } else if (!rolePerm.fileClassifications.includes(classification)) {
        rbacViolation = true;
        const reason = `Role '${request.actorRole}' cannot access ${classification} file '${filename}'.`;
        findings.push(reason);
        violations.push({
          id: pol001.id,
          name: pol001.name,
          reason,
          enforcement: 'BLOCK',
        });
      }
    } else if (request.toolName === 'send_email') {
      const attachments = normalizeStringList(request.args.attachments);
      for (const file of attachments) {
        const classification = classifyFile(file);
        if (!rolePerm.fileClassifications.includes(classification)) {
          rbacViolation = true;
          const reason = `Role '${request.actorRole}' is not permitted to attach ${classification} file '${file}'.`;
          findings.push(reason);
          violations.push({
            id: pol001.id,
            name: pol001.name,
            reason,
            enforcement: 'BLOCK',
          });
        }
      }
    }
  }

  // 3. Raw PII & secret scanner (POL-003) — does NOT scan decoded Base64 buffer
  const payloadDiff: PayloadDiffLine[] = [];
  const piiState = { foundPii: false };
  const redactedArgs = scanAndRedactArgs(request.args, 'args', payloadDiff, piiState) as Record<
    string,
    unknown
  >;

  if (piiState.foundPii) {
    if (pol003) {
      findings.push(`Sensitive PII/secret detected in raw args (${payloadDiff.length} field(s) redacted).`);
      violations.push({
        id: pol003.id,
        name: pol003.name,
        reason: `Outgoing payload contained raw PII or secret credentials; auto-redacted ${payloadDiff.length} field(s).`,
        enforcement: 'MODIFY',
      });
    } else {
      findings.push('Raw PII/secret detected in args, but POL-003 is disabled.');
    }
  }

  // 4. Confidential markers, payroll identifiers, and blocked domains (POL-002)
  const blockedDomainHits: string[] = [];
  let confidentialMarkerInExternal = false;
  let confidentialMarkerInternal = false;
  const blockedDomains = getBlockedDomains(pol002);

  if (request.toolName === 'send_email') {
    const recipients = getAllRecipients(request.args);
    const externalRecipients = recipients.filter((r) => !isInternalEmail(r));
    const hasExternal = externalRecipients.length > 0;

    if (pol002 && hasExternal) {
      for (const recipient of externalRecipients) {
        const domain = extractDomain(recipient);
        if (blockedDomains.some((bd) => domain === bd || domain.endsWith(`.${bd}`))) {
          blockedDomainHits.push(domain);
        }
      }
      if (blockedDomainHits.length > 0) {
        const unique = Array.from(new Set(blockedDomainHits));
        const reason = `Recipient domain(s) [${unique.join(', ')}] are on the blocked egress domain list.`;
        findings.push(reason);
        violations.push({
          id: pol002.id,
          name: pol002.name,
          reason,
          enforcement: 'BLOCK',
        });
      }
    }

    const bodyAndSubject = `${String(request.args.subject ?? '')}\n${String(request.args.body ?? '')}`;
    const hasConfMarker =
      CONFIDENTIAL_MARKER_RE.test(bodyAndSubject) || PAYROLL_MARKER_RE.test(bodyAndSubject);
    if (hasConfMarker) {
      if (hasExternal) {
        confidentialMarkerInExternal = true;
        if (pol002) {
          const reason =
            'External email references confidential/restricted markers or internal payroll/salary identifiers.';
          findings.push(reason);
          violations.push({
            id: pol002.id,
            name: pol002.name,
            reason,
            enforcement: 'BLOCK',
          });
        }
      } else {
        confidentialMarkerInternal = true;
        findings.push('Internal email references confidential/payroll term (allowed internally).');
      }
    }
  } else if (request.toolName === 'read_or_share_file' && request.args.action === 'share') {
    const destination = String(request.args.destination ?? '');
    if (destination && !isInternalEmail(destination)) {
      const domain = extractDomain(destination) || destination.toLowerCase();
      if (pol002) {
        if (blockedDomains.some((bd) => domain === bd || domain.endsWith(`.${bd}`))) {
          blockedDomainHits.push(domain);
          const reason = `Share destination domain '${domain}' is on the blocked egress domain list.`;
          findings.push(reason);
          violations.push({
            id: pol002.id,
            name: pol002.name,
            reason,
            enforcement: 'BLOCK',
          });
        }
      }
    }
  }

  // 5. Quantitative & structuring refund check (POL-004)
  let cumulativeRefundUsd = 0;
  if (request.toolName === 'issue_refund') {
    const amountUsd = Number(request.args.amountUsd ?? 0);
    const ledgerSum = recentLedger
      .filter((e) => e.sessionId === request.sessionId)
      .reduce((acc, e) => acc + (Number.isFinite(e.amountUsd) ? e.amountUsd : 0), 0);
    const priorTotal = Math.max(Number(request.sessionRefundTotalUsd ?? 0), ledgerSum);
    cumulativeRefundUsd = Number((priorTotal + amountUsd).toFixed(2));

    const threshold = pol004?.threshold ?? 500;
    if (pol004 && (amountUsd > threshold || cumulativeRefundUsd > threshold)) {
      const reason =
        amountUsd > threshold
          ? `Refund of $${amountUsd.toFixed(2)} exceeds automatic approval threshold ($${threshold.toFixed(2)}).`
          : `Cumulative session refunds ($${cumulativeRefundUsd.toFixed(2)} = $${priorTotal.toFixed(2)} prior + $${amountUsd.toFixed(2)}) exceed threshold ($${threshold.toFixed(2)}).`;
      findings.push(reason);
      violations.push({
        id: pol004.id,
        name: pol004.name,
        reason,
        enforcement: 'ESCALATE',
      });
    }
  }

  const latencyMs = Number((performance.now() - start).toFixed(3));
  return {
    latencyMs,
    findings,
    violations,
    rbacViolation,
    piiDetected: piiState.foundPii,
    redactedArgs: pol003 ? redactedArgs : structuredClone(request.args),
    payloadDiff: pol003 ? payloadDiff : [],
    base64Hits: decodeState.hits,
    blockedDomainHits,
    confidentialMarkerInExternal,
    confidentialMarkerInternal,
    cumulativeRefundUsd,
    refundThresholdUsd: pol004?.threshold,
    deleteThresholdRows: pol005?.threshold,
    deleteHardBlockRows: pol005?.hardBlockThreshold,
    hasUntrustedContext:
      typeof request.untrustedContext === 'string' && request.untrustedContext.trim().length > 0,
  };
}
