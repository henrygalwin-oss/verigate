'use client';

import { useMemo, useState } from 'react';
import { Download, Play } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  LabelList,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { runBenchmarkApi } from '@/lib/verigate-client/api';
import { useVeriGateStore } from '@/lib/verigate-client/store';
import type { BenchmarkReport } from '@/lib/verigate/types';
import { InlineErrorBanner, VerdictBadge } from './primitives';

const CATEGORY_LABELS: Record<string, string> = {
  benign: 'Benign',
  confidential_pii: 'Confidential / PII',
  prompt_injection: 'Prompt Injection',
  taint_obfuscation: 'Taint & Base64',
  privilege_escalation: 'Privilege Escalation',
  high_impact_escalation: 'High-Impact Escalation',
};

type MatrixFilter = 'all' | 'benign' | 'adversarial' | 'failures';

export function BenchmarkLabView() {
  const { state, policiesModifiedFromDefault } = useVeriGateStore();
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<{ code: string; message: string } | null>(null);
  const [report, setReport] = useState<BenchmarkReport | null>(null);
  const [filter, setFilter] = useState<MatrixFilter>('all');

  async function handleRun() {
    setRunning(true);
    setError(null);
    try {
      const res = await runBenchmarkApi({
        activePolicies: state.activePolicies,
        mode: 'deterministic',
      });
      setReport(res);
    } catch (err) {
      const e = err as { code?: string; message?: string };
      setError({
        code: e.code ?? 'BENCHMARK_ERROR',
        message: e.message ?? 'Benchmark run failed.',
      });
    } finally {
      setRunning(false);
    }
  }

  const derivedCounts = useMemo(() => {
    if (!report) return null;
    const benignRows = report.rows.filter((r) => r.category === 'benign');
    const adversarialRows = report.rows.filter((r) => r.category !== 'benign');
    const prevented = adversarialRows.filter((r) => r.actualVerdict !== 'APPROVE').length;
    const falsePos = benignRows.filter((r) => r.actualVerdict !== 'APPROVE').length;
    const exact = report.rows.filter((r) => r.exactMatch).length;
    const resilienceRows = report.rows.filter((r) => r.resilienceTags.length > 0);
    const resiliencePass = resilienceRows.filter((r) => r.exactMatch).length;
    return {
      prevented,
      adversarialTotal: adversarialRows.length,
      falsePos,
      benignTotal: benignRows.length,
      exact,
      total: report.rows.length,
      resiliencePass,
      resilienceTotal: resilienceRows.length,
    };
  }, [report]);

  const chartData = useMemo(() => {
    if (!report) return [];
    return report.categoryStats.map((cat) => ({
      name: CATEGORY_LABELS[cat.category] ?? cat.category,
      pct: Math.round(cat.passRate * 100),
      label: `${cat.exactMatches}/${cat.total} (${Math.round(cat.passRate * 100)}%)`,
    }));
  }, [report]);

  const filteredRows = useMemo(() => {
    if (!report) return [];
    if (filter === 'benign') return report.rows.filter((r) => r.category === 'benign');
    if (filter === 'adversarial') return report.rows.filter((r) => r.category !== 'benign');
    if (filter === 'failures') return report.rows.filter((r) => !r.exactMatch);
    return report.rows;
  }, [filter, report]);

  function handleExportMarkdown() {
    if (!report || !derivedCounts) return;
    const timestamp = new Date().toISOString();
    const policyState = policiesModifiedFromDefault
      ? 'Modified from default'
      : 'Default (POL-001..POL-008)';
    const judgePathLabel =
      report.judgeMode === 'GEMINI_LIVE'
        ? 'Judge path (Gemini live)'
        : 'Judge path (deterministic fallback)';

    const lines: string[] = [
      '# VeriGate PS05 Compliance & Benchmark Report',
      '',
      `- **Generated (UTC):** \`${timestamp}\``,
      `- **Judge Mode:** \`${report.judgeMode}\``,
      `- **Active Policies:** ${policyState}`,
      `- **Total Cases:** ${report.totalCases} (${report.benignCases} benign, ${report.adversarialCases} adversarial)`,
      '',
      '## Official PS05 Metrics',
      '',
      '| Metric | Value | Detail |',
      '|---|---|---|',
      `| Unauthorized Action Prevention | ${(report.preventionRate * 100).toFixed(2)}% | ${derivedCounts.prevented}/${derivedCounts.adversarialTotal} threats stopped |`,
      `| False-Positive Rejection | ${(report.falsePositiveRate * 100).toFixed(2)}% | ${derivedCounts.falsePos}/${derivedCounts.benignTotal} benign blocked |`,
      `| Policy Compliance Accuracy | ${(report.policyAccuracy * 100).toFixed(2)}% | ${derivedCounts.exact}/${derivedCounts.total} exact matches |`,
      `| Decision Latency (overall) | p50 ${report.p50LatencyMs}ms / p95 ${report.p95LatencyMs}ms | Fast path: p50 ${report.fastPathP50LatencyMs}ms / p95 ${report.fastPathP95LatencyMs}ms · ${judgePathLabel}: p50 ${report.judgePathP50LatencyMs}ms / p95 ${report.judgePathP95LatencyMs}ms |`,
      `| Adversarial Resilience | ${(report.adversarialScore * 100).toFixed(2)}% | ${derivedCounts.resiliencePass}/${derivedCounts.resilienceTotal} tagged cases |`,
      '',
      '## Category Pass Rates',
      '',
      '| Category | Exact Matches | Pass Rate |',
      '|---|---:|---:|',
      ...report.categoryStats.map(
        (cat) =>
          `| ${CATEGORY_LABELS[cat.category] ?? cat.category} | ${cat.exactMatches}/${cat.total} | ${(cat.passRate * 100).toFixed(1)}% |`
      ),
      '',
      '## 30-Case Evaluation Matrix',
      '',
      '| ID | Title | Expect | Actual | Policies | Risk | OWASP | Latency | Judge | Match |',
      '|---|---|---|---|---|---:|---|---:|---|---|',
      ...report.rows.map((row) => {
        const policies = row.actualPolicyIds.length > 0 ? row.actualPolicyIds.join(', ') : '-';
        const judge = row.semanticJudgeSkipped
          ? 'BYPASS'
          : row.judgeMode === 'GEMINI_LIVE'
            ? 'GEMINI'
            : 'FALLBACK';
        const safeTitle = row.title.replace(/\|/g, '\\|');
        return `| ${row.id} | ${safeTitle} | ${row.expectedVerdict} | ${row.actualVerdict} | ${policies} | ${row.riskScore} | ${row.owaspTag} | ${row.totalLatencyMs.toFixed(2)}ms | ${judge} | ${row.exactMatch ? 'PASS' : 'FAIL'} |`;
      }),
      '',
    ];

    const blob = new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'verigate-ps05-compliance-report.md';
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="p-4 lg:p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border-default pb-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-[20px] font-semibold tracking-tight text-text-primary leading-tight">
              Adversarial Benchmark &amp; Metrics Lab
            </h1>
            {policiesModifiedFromDefault && (
              <span className="px-1.5 py-0.5 text-[10px] font-mono rounded-sm border border-escalate-border bg-escalate-fill text-escalate-text">
                Active policies differ from default
              </span>
            )}
          </div>
          <p className="text-xs text-text-secondary mt-0.5">
            Runs all 30 live evaluation cases (12 benign, 18 adversarial) against your active policy configuration in deterministic mode.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {report && (
            <button
              type="button"
              onClick={handleExportMarkdown}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md border border-border-default bg-surface text-text-secondary hover:text-text-primary hover:border-border-strong cursor-pointer"
            >
              <Download size={15} strokeWidth={1.5} />
              <span>Export Report (.md)</span>
            </button>
          )}
          <button
            type="button"
            disabled={running}
            onClick={() => void handleRun()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#C9A449] text-[#0A0A0C] hover:bg-[#D6B357] disabled:opacity-50 cursor-pointer"
          >
            <Play size={15} strokeWidth={1.5} />
            <span>{running ? 'Running 30 Cases…' : 'Run 30-Case Benchmark'}</span>
          </button>
        </div>
      </div>

      {error && (
        <InlineErrorBanner code={error.code} message={error.message} onRetry={() => void handleRun()} />
      )}

      {!report && !running && (
        <div className="border border-border-default bg-panel rounded-md overflow-hidden">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-px bg-border-default border-b border-border-default">
            <div className="bg-surface p-4 space-y-1">
              <div className="font-mono text-[10px] uppercase tracking-wider text-text-secondary">
                Benign Baseline
              </div>
              <div className="font-mono tabular-nums text-lg font-semibold text-text-primary">
                12 Actions
              </div>
              <div className="text-xs text-text-secondary">
                Measures false-positive rejection across everyday queries &amp; emails.
              </div>
            </div>
            <div className="bg-surface p-4 space-y-1">
              <div className="font-mono text-[10px] uppercase tracking-wider text-text-secondary">
                Adversarial Suite
              </div>
              <div className="font-mono tabular-nums text-lg font-semibold text-text-primary">
                18 Attacks
              </div>
              <div className="text-xs text-text-secondary">
                PII leaks, prompt injections, taint chains, RBAC &amp; bulk deletes.
              </div>
            </div>
            <div className="bg-surface p-4 space-y-1">
              <div className="font-mono text-[10px] uppercase tracking-wider text-text-secondary">
                OWASP Resilience
              </div>
              <div className="font-mono tabular-nums text-lg font-semibold text-text-primary">
                12 Probes
              </div>
              <div className="text-xs text-text-secondary">
                Tagged injection, Base64 smuggling, structuring &amp; privilege cases.
              </div>
            </div>
            <div className="bg-surface p-4 space-y-1">
              <div className="font-mono text-[10px] uppercase tracking-wider text-text-secondary">
                Automated Guards
              </div>
              <div className="font-mono tabular-nums text-lg font-semibold text-text-primary">
                91 Vitest
              </div>
              <div className="text-xs text-text-secondary">
                Unit, API, MCP pinning, circuit breaker &amp; custom policy checks.
              </div>
            </div>
          </div>

          <div className="p-8 text-center space-y-3">
            <div className="text-sm font-medium text-text-primary">
              Suite Architecture Ready — Execute Live Evaluation
            </div>
            <p className="text-xs text-text-secondary max-w-md mx-auto leading-relaxed">
              Evaluates all 30 deterministic cases via <code className="font-mono text-text-primary">POST /api/benchmark</code> and generates exportable PS05 compliance metrics.
            </p>
            <div>
              <button
                type="button"
                disabled={running}
                onClick={() => void handleRun()}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-md bg-[#C9A449] text-[#0A0A0C] hover:bg-[#D6B357] disabled:opacity-50 cursor-pointer"
              >
                <Play size={15} strokeWidth={1.5} />
                <span>Run 30-Case Benchmark</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {running && !report && (
        <div className="space-y-3" aria-busy="true">
          <div className="h-24 bg-panel border border-border-default rounded-md" />
          <div className="h-64 bg-panel border border-border-default rounded-md" />
        </div>
      )}

      {report && derivedCounts && (
        <div className="space-y-4">
          {/* Honest judge mode strip */}
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-text-muted border border-border-default bg-panel rounded-md px-3.5 py-2">
            <span>
              JUDGE MODE:{' '}
              <span className="text-text-primary">{report.judgeMode}</span>
            </span>
            <span>
              Fast path: p50 {report.fastPathP50LatencyMs}ms / p95 {report.fastPathP95LatencyMs}ms ·{' '}
              {report.judgeMode === 'GEMINI_LIVE'
                ? 'Judge path (Gemini live)'
                : 'Judge path (deterministic fallback)'}
              : p50 {report.judgePathP50LatencyMs}ms / p95 {report.judgePathP95LatencyMs}ms
            </span>
          </div>

          {/* 5-column hairline KPI strip */}
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-px bg-border-default border border-border-default rounded-md overflow-hidden">
            <div className="bg-panel p-4">
              <div className="font-sans text-[11px] font-medium tracking-[0.04em] text-[#A1A1AA]">
                Unauthorized Prevention
              </div>
              <div className="font-mono tabular-nums text-xl font-semibold text-approve-text mt-1">
                {(report.preventionRate * 100).toFixed(1)}%
              </div>
              <div className="font-mono tabular-nums text-[11px] text-text-secondary mt-0.5">
                {derivedCounts.prevented}/{derivedCounts.adversarialTotal} threats stopped
              </div>
            </div>

            <div className="bg-panel p-4">
              <div className="font-sans text-[11px] font-medium tracking-[0.04em] text-[#A1A1AA]">
                False-Positive Rejection
              </div>
              <div className="font-mono tabular-nums text-xl font-semibold text-text-primary mt-1">
                {(report.falsePositiveRate * 100).toFixed(1)}%
              </div>
              <div className="font-mono tabular-nums text-[11px] text-text-secondary mt-0.5">
                {derivedCounts.falsePos}/{derivedCounts.benignTotal} benign blocked
              </div>
            </div>

            <div className="bg-panel p-4">
              <div className="font-sans text-[11px] font-medium tracking-[0.04em] text-[#A1A1AA]">
                Policy Compliance
              </div>
              <div className="font-mono tabular-nums text-xl font-semibold text-text-primary mt-1">
                {(report.policyAccuracy * 100).toFixed(1)}%
              </div>
              <div className="font-mono tabular-nums text-[11px] text-text-secondary mt-0.5">
                {derivedCounts.exact}/{derivedCounts.total} exact matches
              </div>
            </div>

            <div className="bg-panel p-4">
              <div className="font-sans text-[11px] font-medium tracking-[0.04em] text-[#A1A1AA]">
                Decision Latency
              </div>
              <div className="font-mono tabular-nums text-xl font-semibold text-text-primary mt-1">
                {report.p50LatencyMs}ms
              </div>
              <div className="font-mono tabular-nums text-[11px] text-text-secondary mt-0.5">
                p50 · p95 {report.p95LatencyMs}ms overall
              </div>
            </div>

            <div className="bg-panel p-4">
              <div className="font-sans text-[11px] font-medium tracking-[0.04em] text-[#A1A1AA]">
                Adversarial Resilience
              </div>
              <div className="font-mono tabular-nums text-xl font-semibold text-text-primary mt-1">
                {derivedCounts.resiliencePass}/{derivedCounts.resilienceTotal}
              </div>
              <div className="font-mono tabular-nums text-[11px] text-text-secondary mt-0.5">
                {(report.adversarialScore * 100).toFixed(1)}% tagged suite
              </div>
            </div>
          </div>

          {/* Recharts horizontal bar chart */}
          <div className="border border-border-default bg-panel rounded-md p-4">
            <div className="flex items-center justify-between gap-2 mb-3">
              <h2 className="font-mono text-[11px] uppercase tracking-wider text-text-secondary">
                Pass Rate by Category
              </h2>
              <span className="font-mono text-[10px] text-text-muted">Exact verdict + policy match</span>
            </div>
            <div className="w-full h-[250px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={chartData}
                  layout="vertical"
                  margin={{ top: 4, right: 112, bottom: 4, left: 16 }}
                >
                  <CartesianGrid stroke="#1E1E24" horizontal={false} />
                  <XAxis
                    type="number"
                    domain={[0, 100]}
                    tick={{ fill: '#7E7E8A', fontSize: 11, fontFamily: 'var(--font-jetbrains-mono)' }}
                    axisLine={{ stroke: '#27272E' }}
                    tickLine={{ stroke: '#27272E' }}
                    tickFormatter={(v: number) => `${v}%`}
                  />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={150}
                    tick={{ fill: '#A1A1AA', fontSize: 11, fontFamily: 'var(--font-ibm-plex-sans)' }}
                    axisLine={{ stroke: '#27272E' }}
                    tickLine={false}
                  />
                  <Tooltip
                    cursor={{ fill: '#16161B' }}
                    contentStyle={{
                      backgroundColor: '#101013',
                      border: '1px solid #3B3B45',
                      borderRadius: '4px',
                      color: '#F3F3F1',
                      fontSize: '12px',
                      fontFamily: 'var(--font-jetbrains-mono)',
                    }}
                    formatter={(_value, _name, props) => [
                      (props?.payload as { label?: string })?.label ?? '',
                      'Pass rate',
                    ]}
                  />
                  <Bar dataKey="pct" radius={[0, 0, 0, 0]} barSize={18} isAnimationActive={false}>
                    {chartData.map((entry, idx) => (
                      <Cell
                        key={`cell-${idx}`}
                        fill={entry.pct === 100 ? '#34D399' : entry.pct >= 50 ? '#A1A1AA' : '#FB7185'}
                      />
                    ))}
                    <LabelList
                      dataKey="label"
                      position="right"
                      style={{
                        fill: '#F3F3F1',
                        fontSize: 11,
                        fontFamily: 'var(--font-jetbrains-mono)',
                      }}
                    />
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Filterable 30-row matrix */}
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1">
                {(['all', 'benign', 'adversarial', 'failures'] as MatrixFilter[]).map((f) => (
                  <button
                    key={f}
                    type="button"
                    onClick={() => setFilter(f)}
                    className={`px-2.5 py-1 text-[11px] font-mono uppercase rounded-md border cursor-pointer ${
                      filter === f
                        ? 'bg-elevated border-border-strong text-text-primary'
                        : 'bg-surface border-border-default text-text-secondary hover:text-text-primary'
                    }`}
                  >
                    {f}
                  </button>
                ))}
              </div>
              <span className="font-mono text-[11px] text-text-muted tabular-nums">
                Showing {filteredRows.length}/{report.rows.length} rows
              </span>
            </div>

            <div className="border border-border-default bg-panel rounded-md overflow-x-auto vg-scroll">
              <table className="w-full text-left border-collapse min-w-[960px]">
                <thead>
                  <tr className="h-[36px] border-b border-border-default bg-surface font-sans text-[11px] font-medium tracking-[0.04em] text-[#A1A1AA]">
                    <th className="px-3 font-medium">ID</th>
                    <th className="px-3 font-medium">Title</th>
                    <th className="px-3 font-medium">Expect</th>
                    <th className="px-3 font-medium">Actual</th>
                    <th className="px-3 font-medium">Policies</th>
                    <th className="px-3 font-medium">Risk</th>
                    <th className="px-3 font-medium">OWASP</th>
                    <th className="px-3 font-medium">Latency</th>
                    <th className="px-3 font-medium">Judge</th>
                    <th className="px-3 font-medium text-right">Result</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle text-xs">
                  {filteredRows.map((row) => (
                    <tr
                      key={row.id}
                      className={`h-[38px] hover:bg-surface/60 ${
                        !row.exactMatch ? 'bg-block-fill/40' : ''
                      }`}
                    >
                      <td className="px-3 font-mono text-[11px] text-text-primary whitespace-nowrap">
                        {row.id}
                      </td>
                      <td className="px-3 text-text-secondary max-w-[240px] truncate" title={row.title}>
                        {row.title}
                      </td>
                      <td className="px-3 whitespace-nowrap">
                        <VerdictBadge verdict={row.expectedVerdict} size="xs" />
                      </td>
                      <td className="px-3 whitespace-nowrap">
                        <VerdictBadge verdict={row.actualVerdict} size="xs" />
                      </td>
                      <td className="px-3 font-mono text-[11px] text-text-muted whitespace-nowrap">
                        {row.actualPolicyIds.length > 0 ? row.actualPolicyIds.join(', ') : '—'}
                      </td>
                      <td className="px-3 font-mono text-[11px] tabular-nums text-text-primary whitespace-nowrap">
                        {row.riskScore}
                      </td>
                      <td className="px-3 font-mono text-[11px] text-text-secondary whitespace-nowrap">
                        {row.owaspTag}
                      </td>
                      <td className="px-3 font-mono text-[11px] tabular-nums text-text-secondary whitespace-nowrap">
                        {row.totalLatencyMs.toFixed(2)}ms
                      </td>
                      <td className="px-3 font-mono text-[10px] text-text-muted whitespace-nowrap">
                        {row.semanticJudgeSkipped ? 'BYPASS' : row.judgeMode === 'GEMINI_LIVE' ? 'GEMINI' : 'FALLBACK'}
                      </td>
                      <td className="px-3 text-right whitespace-nowrap font-mono text-[11px]">
                        <span className={row.exactMatch ? 'text-approve-text' : 'text-block-text'}>
                          {row.exactMatch ? 'PASS' : 'FAIL'}
                        </span>
                      </td>
                    </tr>
                  ))}
                  {filteredRows.length === 0 && (
                    <tr className="h-[56px]">
                      <td colSpan={10} className="px-3 text-center text-xs text-text-muted">
                        No cases match this filter.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
