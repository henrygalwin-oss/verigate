import { NextResponse } from 'next/server';
import { getPermitSecretStatus, type AuditHead, type PolicyRule } from '@/lib/verigate';

const MAX_BODY_BYTES = 262_144;

export function jsonError(status: number, code: string, message: string): NextResponse {
  return NextResponse.json({ error: { code, message } }, { status });
}

export function requirePermitSecret(): NextResponse | null {
  const status = getPermitSecretStatus();
  if (!status.valid) {
    return jsonError(
      503,
      'PERMIT_SECRET_MISCONFIGURED',
      status.reason ?? 'VERIGATE_PERMIT_SECRET is required in deployment environments.'
    );
  }
  return null;
}

export async function readBoundedJson(
  req: Request
): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; response: NextResponse }> {
  const contentLength = req.headers.get('content-length');
  if (contentLength && Number(contentLength) > MAX_BODY_BYTES) {
    return {
      ok: false,
      response: jsonError(413, 'PAYLOAD_TOO_LARGE', 'Request body exceeds 256 KB limit.'),
    };
  }

  try {
    const raw = await req.text();
    if (Buffer.byteLength(raw, 'utf8') > MAX_BODY_BYTES) {
      return {
        ok: false,
        response: jsonError(413, 'PAYLOAD_TOO_LARGE', 'Request body exceeds 256 KB limit.'),
      };
    }
    if (!raw.trim()) {
      return { ok: true, data: {} };
    }
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {
        ok: false,
        response: jsonError(400, 'INVALID_JSON', 'Request body must be a JSON object.'),
      };
    }
    return { ok: true, data: parsed as Record<string, unknown> };
  } catch {
    return {
      ok: false,
      response: jsonError(400, 'INVALID_JSON', 'Malformed JSON request body.'),
    };
  }
}

export function isValidAuditHead(value: unknown): value is AuditHead {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const head = value as Record<string, unknown>;
  return (
    typeof head.index === 'number' &&
    Number.isInteger(head.index) &&
    head.index >= 0 &&
    typeof head.entryHash === 'string' &&
    /^[0-9a-f]{64}$/i.test(head.entryHash)
  );
}

export function isValidPolicyArray(value: unknown): value is PolicyRule[] {
  if (!Array.isArray(value)) return false;
  return value.every((item) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return false;
    const p = item as Record<string, unknown>;
    return (
      typeof p.id === 'string' &&
      typeof p.name === 'string' &&
      typeof p.description === 'string' &&
      typeof p.enabled === 'boolean' &&
      (p.enforcement === 'BLOCK' || p.enforcement === 'MODIFY' || p.enforcement === 'ESCALATE') &&
      typeof p.owaspTag === 'string'
    );
  });
}
