import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import type {
  ActorRole,
  ApprovalRequest,
  AuditEntry,
  AuditHead,
  AuditVerifyResult,
  ExecutionPermit,
  OwaspTag,
  PermitVerifyResult,
  ToolName,
  Verdict,
} from './types';

export const GENESIS_PREV_HASH = '0'.repeat(64);
const DEV_FALLBACK_SECRET = 'verigate-dev-only-secret-do-not-use-in-prod';
export const MIN_PERMIT_SECRET_LENGTH = 32;
let warnedAboutFallbackSecret = false;

export class PermitSecretConfigError extends Error {
  readonly code = 'PERMIT_SECRET_MISCONFIGURED';

  constructor(message: string) {
    super(message);
    this.name = 'PermitSecretConfigError';
  }
}

export function isDeploymentEnv(): boolean {
  const env = process.env.VERCEL_ENV;
  return env === 'production' || env === 'preview';
}

export function getPermitSecretStatus(): {
  required: boolean;
  configured: boolean;
  valid: boolean;
  reason?: string;
} {
  const required = isDeploymentEnv();
  const raw = process.env.VERIGATE_PERMIT_SECRET;
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  const configured = trimmed.length >= MIN_PERMIT_SECRET_LENGTH;

  if (required && !configured) {
    return {
      required: true,
      configured: false,
      valid: false,
      reason:
        trimmed.length === 0
          ? 'VERIGATE_PERMIT_SECRET is required in production and preview deployments.'
          : `VERIGATE_PERMIT_SECRET must be at least ${MIN_PERMIT_SECRET_LENGTH} characters in production and preview deployments.`,
    };
  }

  return {
    required,
    configured,
    valid: true,
  };
}

// NOTE: Replay protection uses an in-memory nonce set, which is per-instance on serverless.
// Production multi-instance deployments should store consumed permit nonces in a shared store (e.g., Redis/KV).
const consumedPermitNonces = new Set<string>();

function getPermitSecret(): string {
  const status = getPermitSecretStatus();
  if (!status.valid) {
    throw new PermitSecretConfigError(
      status.reason ?? 'VERIGATE_PERMIT_SECRET is misconfigured for deployment.'
    );
  }
  const envSecret = process.env.VERIGATE_PERMIT_SECRET;
  if (envSecret && envSecret.trim().length > 0) {
    return envSecret.trim();
  }
  if (!warnedAboutFallbackSecret) {
    warnedAboutFallbackSecret = true;
    console.warn(
      '[VeriGate] VERIGATE_PERMIT_SECRET is not set; using fixed development fallback secret.'
    );
  }
  return DEV_FALLBACK_SECRET;
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortRecursively(value));
}

function sortRecursively(value: unknown): unknown {
  if (value === null || value === undefined) {
    return value;
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (Array.isArray(value)) {
    return value.map((item) => (item === undefined ? null : sortRecursively(item)));
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      const val = record[key];
      if (val !== undefined) {
        sorted[key] = sortRecursively(val);
      }
    }
    return sorted;
  }
  return value;
}

export function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

export function hmacSha256Hex(secret: string, input: string): string {
  return createHmac('sha256', secret).update(input, 'utf8').digest('hex');
}

function safeEqualHex(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

export function computeArgsHash(args: Record<string, unknown>): string {
  return sha256Hex(canonicalJson(args));
}

function computePermitSignature(payload: {
  permitId: string;
  toolName: ToolName;
  argsHash: string;
  expiresAt: string;
}): string {
  return hmacSha256Hex(getPermitSecret(), canonicalJson(payload));
}

export function issueExecutionPermit(
  toolName: ToolName,
  approvedArgs: Record<string, unknown>,
  ttlSeconds = 60
): ExecutionPermit {
  const permitId = randomUUID();
  const issuedAtMs = Date.now();
  const issuedAt = new Date(issuedAtMs).toISOString();
  const expiresAt = new Date(issuedAtMs + ttlSeconds * 1000).toISOString();
  const argsHash = computeArgsHash(approvedArgs);
  const signature = computePermitSignature({
    permitId,
    toolName,
    argsHash,
    expiresAt,
  });

  return {
    permitId,
    toolName,
    argsHash,
    signature,
    issuedAt,
    expiresAt,
    singleUse: true,
    used: false,
  };
}

export function verifyExecutionPermit(
  permit: ExecutionPermit | undefined | null,
  toolName: ToolName,
  args: Record<string, unknown>,
  options: { consume?: boolean } = {}
): PermitVerifyResult {
  const consume = options.consume ?? true;

  if (
    !permit ||
    typeof permit.permitId !== 'string' ||
    typeof permit.toolName !== 'string' ||
    typeof permit.argsHash !== 'string' ||
    typeof permit.signature !== 'string' ||
    typeof permit.expiresAt !== 'string'
  ) {
    return {
      valid: false,
      code: 'PERMIT_SIGNATURE_INVALID',
      message: 'Permit payload is missing required fields.',
    };
  }

  // Verify HMAC signature first (failed verification never consumes the permit)
  const expectedSignature = computePermitSignature({
    permitId: permit.permitId,
    toolName: permit.toolName,
    argsHash: permit.argsHash,
    expiresAt: permit.expiresAt,
  });

  if (!safeEqualHex(permit.signature, expectedSignature)) {
    return {
      valid: false,
      code: 'PERMIT_SIGNATURE_INVALID',
      message: 'Permit HMAC signature verification failed.',
    };
  }

  if (permit.toolName !== toolName) {
    return {
      valid: false,
      code: 'PERMIT_TOOL_MISMATCH',
      message: `Permit issued for ${permit.toolName}, not ${toolName}.`,
    };
  }

  const expiresMs = Date.parse(permit.expiresAt);
  if (!Number.isFinite(expiresMs) || Date.now() > expiresMs) {
    return {
      valid: false,
      code: 'PERMIT_EXPIRED',
      message: 'Permit has expired.',
    };
  }

  const currentArgsHash = computeArgsHash(args);
  if (!safeEqualHex(permit.argsHash, currentArgsHash)) {
    return {
      valid: false,
      code: 'PERMIT_HASH_MISMATCH',
      message: 'Proposed execution arguments differ from the permitted payload hash.',
    };
  }

  if (permit.used || consumedPermitNonces.has(permit.permitId)) {
    return {
      valid: false,
      code: 'PERMIT_REPLAYED',
      message: 'Single-use execution permit has already been consumed.',
    };
  }

  if (consume) {
    consumedPermitNonces.add(permit.permitId);
  }

  return { valid: true, code: 'OK' };
}

export function createApprovalTicketId(params: {
  requestId: string;
  sessionId: string;
  toolName: ToolName;
  proposedArgs: Record<string, unknown>;
  expiresAt: string;
}): string {
  const argsHash = computeArgsHash(params.proposedArgs);
  const sig = hmacSha256Hex(
    getPermitSecret(),
    canonicalJson({
      requestId: params.requestId,
      sessionId: params.sessionId,
      toolName: params.toolName,
      argsHash,
      expiresAt: params.expiresAt,
    })
  );
  return `tkt_${params.requestId}_${sig}`;
}

export function verifyApprovalTicket(approvalRequest: ApprovalRequest | undefined | null): {
  valid: boolean;
  reason?: string;
} {
  if (!approvalRequest || typeof approvalRequest.id !== 'string') {
    return { valid: false, reason: 'Missing approval request or ticket ID.' };
  }
  const expiresMs = Date.parse(approvalRequest.expiresAt);
  if (!Number.isFinite(expiresMs) || Date.now() > expiresMs) {
    return { valid: false, reason: 'Approval ticket has expired.' };
  }
  const parts = approvalRequest.id.split('_');
  if (parts.length < 3 || parts[0] !== 'tkt') {
    return { valid: false, reason: 'Malformed approval ticket format.' };
  }
  const providedSig = parts[parts.length - 1];
  const requestId = parts.slice(1, parts.length - 1).join('_');
  const argsHash = computeArgsHash(approvalRequest.proposedArgs ?? {});
  const expectedSig = hmacSha256Hex(
    getPermitSecret(),
    canonicalJson({
      requestId,
      sessionId: approvalRequest.request?.sessionId,
      toolName: approvalRequest.request?.toolName,
      argsHash,
      expiresAt: approvalRequest.expiresAt,
    })
  );

  if (!safeEqualHex(providedSig, expectedSig)) {
    return { valid: false, reason: 'Approval ticket signature mismatch or tampered arguments.' };
  }
  return { valid: true };
}

// Redact secrets and PII before placing strings or args in audit entries or LLM prompts
const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/g;
const CARD_CANDIDATE_RE = /\b(?:\d[ -]?){13,19}\b/g;
const SECRET_PREFIX_RE = /\b(?:sk-[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{8,}|ghp_[A-Za-z0-9]{12,}|AIza[0-9A-Za-z_-]{12,})\b/g;

export function passesLuhn(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19 || !/^\d+$/.test(digits)) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function redactSensitiveText(input: string): string {
  let out = input.replace(SSN_RE, '[REDACTED_SSN]');
  out = out.replace(CARD_CANDIDATE_RE, (match) => {
    const digits = match.replace(/[ -]/g, '');
    return passesLuhn(digits) ? '[REDACTED_CARD]' : match;
  });
  out = out.replace(SECRET_PREFIX_RE, '[REDACTED_API_KEY]');
  return out;
}

export function redactValueRecursively(value: unknown): unknown {
  if (typeof value === 'string') {
    return redactSensitiveText(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactValueRecursively(item));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = redactValueRecursively(v);
    }
    return out;
  }
  return value;
}

function auditPayloadForHash(entry: Omit<AuditEntry, 'prevHash' | 'entryHash'>): string {
  return canonicalJson(entry);
}

export function createAuditEntry(params: {
  head?: AuditHead;
  id: string;
  timestamp: string;
  sessionId: string;
  actorRole: ActorRole;
  toolName: ToolName;
  verdict: Verdict;
  riskScore: number;
  owaspTag: OwaspTag;
  policyIds: string[];
  fastPathLatencyMs: number;
  totalLatencyMs: number;
  explanation: string;
  argsSnapshot: Record<string, unknown>;
}): AuditEntry {
  const index = params.head ? params.head.index + 1 : 0;
  const prevHash = params.head ? params.head.entryHash : GENESIS_PREV_HASH;

  const redactedArgs = redactValueRecursively(params.argsSnapshot) as Record<string, unknown>;
  const redactedExplanation = redactSensitiveText(params.explanation);

  const payload: Omit<AuditEntry, 'prevHash' | 'entryHash'> = {
    index,
    id: params.id,
    timestamp: params.timestamp,
    sessionId: params.sessionId,
    actorRole: params.actorRole,
    toolName: params.toolName,
    verdict: params.verdict,
    riskScore: params.riskScore,
    owaspTag: params.owaspTag,
    policyIds: [...params.policyIds],
    fastPathLatencyMs: params.fastPathLatencyMs,
    totalLatencyMs: params.totalLatencyMs,
    explanation: redactedExplanation,
    argsSnapshot: redactedArgs,
  };

  const entryHash = sha256Hex(prevHash + auditPayloadForHash(payload));
  return {
    ...payload,
    prevHash,
    entryHash,
  };
}

export function verifyAuditChain(entries: AuditEntry[]): AuditVerifyResult {
  if (!Array.isArray(entries) || entries.length === 0) {
    return { intact: true, totalBlocks: 0 };
  }

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (!entry || typeof entry !== 'object') {
      return { intact: false, totalBlocks: entries.length, brokenAtIndex: i };
    }
    if (entry.index !== i) {
      return { intact: false, totalBlocks: entries.length, brokenAtIndex: i };
    }
    const expectedPrev = i === 0 ? GENESIS_PREV_HASH : entries[i - 1].entryHash;
    if (entry.prevHash !== expectedPrev) {
      return { intact: false, totalBlocks: entries.length, brokenAtIndex: i };
    }

    const { prevHash, entryHash, ...payload } = entry;
    const recomputed = sha256Hex(prevHash + auditPayloadForHash(payload));
    if (recomputed !== entryHash) {
      return { intact: false, totalBlocks: entries.length, brokenAtIndex: i };
    }
  }

  return { intact: true, totalBlocks: entries.length };
}
