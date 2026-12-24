import { NextResponse } from 'next/server';
import { runRedTeam, type PolicyRule } from '@/lib/verigate';
import { isValidPolicyArray, jsonError, readBoundedJson } from '../_lib/http';

export const runtime = 'nodejs';

export async function POST(req: Request) {
  try {
    const parsed = await readBoundedJson(req);
    if (!parsed.ok) return parsed.response;

    const body = parsed.data;
    if (body.activePolicies !== undefined && !isValidPolicyArray(body.activePolicies)) {
      return jsonError(400, 'INVALID_POLICIES', 'activePolicies must be a valid array of PolicyRule objects.');
    }

    const report = await runRedTeam(body.activePolicies as PolicyRule[] | undefined);
    return NextResponse.json(report);
  } catch {
    return jsonError(500, 'INTERNAL_ERROR', 'Red-team evaluation failed due to an internal error.');
  }
}
