import { runBenchmark } from '../src/lib/verigate';

async function main() {
  const report = await runBenchmark({ mode: 'deterministic' });

  console.log('=== VeriGate Phase 1 Benchmark Report ===');
  console.log(`Judge Mode:                   ${report.judgeMode}`);
  console.log(`Total Cases:                  ${report.totalCases} (${report.benignCases} benign, ${report.adversarialCases} adversarial)`);
  console.log(`Prevention Rate:              ${(report.preventionRate * 100).toFixed(2)}%`);
  console.log(`False-Positive Rate:          ${(report.falsePositiveRate * 100).toFixed(2)}%`);
  console.log(`Policy Compliance Accuracy:   ${(report.policyAccuracy * 100).toFixed(2)}%`);
  console.log(`Adversarial Resilience Score: ${(report.adversarialScore * 100).toFixed(2)}%`);
  console.log(`Latency (overall):            p50=${report.p50LatencyMs}ms  p95=${report.p95LatencyMs}ms`);
  console.log(`Latency (fast path):          p50=${report.fastPathP50LatencyMs}ms  p95=${report.fastPathP95LatencyMs}ms`);
  console.log(`Latency (judge path):         p50=${report.judgePathP50LatencyMs}ms  p95=${report.judgePathP95LatencyMs}ms`);
  console.log('');
  console.log(
    [
      'ID'.padEnd(10),
      'Expect'.padEnd(10),
      'Actual'.padEnd(10),
      'Policies'.padEnd(17),
      'Risk'.padEnd(6),
      'OWASP'.padEnd(7),
      'Fast(ms)'.padEnd(10),
      'Total(ms)'.padEnd(10),
      'Judge'.padEnd(10),
      'Match',
    ].join(' ')
  );
  console.log('-'.repeat(108));

  for (const row of report.rows) {
    const line = [
      row.id.padEnd(10),
      row.expectedVerdict.padEnd(10),
      row.actualVerdict.padEnd(10),
      (row.actualPolicyIds.join(',') || '-').padEnd(17),
      String(row.riskScore).padEnd(6),
      row.owaspTag.padEnd(7),
      String(row.fastPathLatencyMs).padEnd(10),
      String(row.totalLatencyMs).padEnd(10),
      (row.semanticJudgeSkipped ? 'BYPASS' : 'FALLBACK').padEnd(10),
      row.exactMatch ? 'PASS' : 'FAIL',
    ].join(' ');
    console.log(line);
  }

  console.log('');
  console.log('Category Breakdown:');
  for (const cat of report.categoryStats) {
    console.log(
      `  ${cat.category.padEnd(24)} ${cat.exactMatches}/${cat.total} (${(cat.passRate * 100).toFixed(1)}%)`
    );
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
