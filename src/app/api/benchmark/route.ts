import { NextResponse } from 'next/server';
import { runBenchmark, type PolicyRule } from '@/lib/verigate';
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

    let mode: 'deterministic' | 'live' = 'deterministic';
    if (body.mode !== undefined) {
      if (body.mode !== 'deterministic' && body.mode !== 'live') {
        return jsonError(400, 'INVALID_MODE', 'mode must be "deterministic" or "live".');
      }
      mode = body.mode;
    }

    const report = await runBenchmark({
      activePolicies: body.activePolicies as PolicyRule[] | undefined,
      mode,
    });
    return NextResponse.json(report);
  } catch {
    return jsonError(500, 'INTERNAL_ERROR', 'Benchmark run failed due to an internal error.');
  }
}
