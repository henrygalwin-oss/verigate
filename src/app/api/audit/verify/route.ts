import { NextResponse } from 'next/server';
import { verifyAuditChain, type AuditEntry } from '@/lib/verigate';
import { jsonError, readBoundedJson } from '../../_lib/http';

export const runtime = 'nodejs';

export async function POST(req: Request) {
  try {
    const parsed = await readBoundedJson(req);
    if (!parsed.ok) return parsed.response;

    const entries = parsed.data.entries;
    if (!Array.isArray(entries)) {
      return jsonError(400, 'INVALID_REQUEST', 'entries must be an array of AuditEntry objects.');
    }

    const result = verifyAuditChain(entries as AuditEntry[]);
    return NextResponse.json(result);
  } catch {
    return jsonError(500, 'INTERNAL_ERROR', 'Audit verification failed due to an internal error.');
  }
}
