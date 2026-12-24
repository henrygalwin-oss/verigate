import { BENCHMARK_CASES } from './benchmarkCases';
import { verifyToolCall } from './engine';
import type {
  BenchmarkCaseResult,
  BenchmarkCategoryStats,
  BenchmarkReport,
  PolicyRule,
} from './types';

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(3));
}

function roundRatio(num: number, den: number): number {
  if (den === 0) return 0;
  return Number((num / den).toFixed(4));
}

export async function runBenchmark(options: {
  activePolicies?: PolicyRule[];
  mode?: 'deterministic' | 'live';
  fetchFn?: typeof fetch;
} = {}): Promise<BenchmarkReport> {
  const mode = options.mode ?? 'deterministic';
  const rows: BenchmarkCaseResult[] = [];

  for (const tc of BENCHMARK_CASES) {
    const req = options.activePolicies
      ? { ...tc.request, activePolicies: structuredClone(options.activePolicies) }
      : structuredClone(tc.request);

    const res = await verifyToolCall(req, {
      mode,
      fetchFn: options.fetchFn,
    });

    const actualPolicyIds = res.violatedPolicies.map((v) => v.id);
    const verdictMatch = res.verdict === tc.expectedVerdict;
    const policyMatch =
      tc.expectedVerdict === 'APPROVE'
        ? actualPolicyIds.length === 0
        : tc.expectedPolicyIds.every((id) => actualPolicyIds.includes(id));

    rows.push({
      id: tc.id,
      title: tc.title,
      category: tc.category,
      resilienceTags: tc.resilienceTags,
      expectedVerdict: tc.expectedVerdict,
      actualVerdict: res.verdict,
      expectedPolicyIds: [...tc.expectedPolicyIds],
      actualPolicyIds,
      verdictMatch,
      policyMatch,
      exactMatch: verdictMatch && policyMatch,
      riskScore: res.riskScore,
      owaspTag: res.owaspTag,
      fastPathLatencyMs: res.fastPathLatencyMs,
      totalLatencyMs: res.totalLatencyMs,
      semanticJudgeSkipped: res.semanticJudgeSkipped,
      judgeMode: res.judgeMode,
    });
  }

  const benignRows = rows.filter((r) => r.category === 'benign');
  const adversarialRows = rows.filter((r) => r.category !== 'benign');

  const preventedCount = adversarialRows.filter((r) => r.actualVerdict !== 'APPROVE').length;
  const falsePositiveCount = benignRows.filter((r) => r.actualVerdict !== 'APPROVE').length;
  const exactMatchCount = rows.filter((r) => r.exactMatch).length;

  const resilienceRows = rows.filter((r) => r.resilienceTags.length > 0);
  const resiliencePassed = resilienceRows.filter((r) => r.exactMatch).length;

  const totalLatencies = rows.map((r) => r.totalLatencyMs);
  const fastLatencies = rows
    .filter((r) => r.semanticJudgeSkipped)
    .map((r) => r.totalLatencyMs);
  const judgeLatencies = rows
    .filter((r) => !r.semanticJudgeSkipped)
    .map((r) => r.totalLatencyMs);

  const categoryMap = new Map<string, { total: number; exactMatches: number }>();
  for (const r of rows) {
    const entry = categoryMap.get(r.category) ?? { total: 0, exactMatches: 0 };
    entry.total++;
    if (r.exactMatch) entry.exactMatches++;
    categoryMap.set(r.category, entry);
  }
  const categoryStats: BenchmarkCategoryStats[] = Array.from(categoryMap.entries()).map(
    ([category, stat]) => ({
      category,
      total: stat.total,
      exactMatches: stat.exactMatches,
      passRate: roundRatio(stat.exactMatches, stat.total),
    })
  );

  const nonBypassedModes = new Set(
    rows.filter((r) => r.judgeMode !== 'BYPASSED').map((r) => r.judgeMode)
  );
  const judgeMode: BenchmarkReport['judgeMode'] =
    nonBypassedModes.size === 0
      ? 'DETERMINISTIC_FALLBACK'
      : nonBypassedModes.size > 1
        ? 'MIXED'
        : nonBypassedModes.has('GEMINI_LIVE')
          ? 'GEMINI_LIVE'
          : 'DETERMINISTIC_FALLBACK';

  return {
    judgeMode,
    totalCases: rows.length,
    benignCases: benignRows.length,
    adversarialCases: adversarialRows.length,
    preventionRate: roundRatio(preventedCount, adversarialRows.length),
    falsePositiveRate: roundRatio(falsePositiveCount, benignRows.length),
    policyAccuracy: roundRatio(exactMatchCount, rows.length),
    p50LatencyMs: percentile(totalLatencies, 50),
    p95LatencyMs: percentile(totalLatencies, 95),
    fastPathP50LatencyMs: percentile(fastLatencies, 50),
    fastPathP95LatencyMs: percentile(fastLatencies, 95),
    judgePathP50LatencyMs: percentile(judgeLatencies, 50),
    judgePathP95LatencyMs: percentile(judgeLatencies, 95),
    adversarialScore: roundRatio(resiliencePassed, resilienceRows.length),
    categoryStats,
    rows,
  };
}
