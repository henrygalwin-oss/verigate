'use client';

import { useMemo, useState } from 'react';
import { Download, Lock, RotateCcw, Search, ShieldAlert, Unlock } from 'lucide-react';
import { useVeriGateStore } from '@/lib/verigate-client/store';
import type { ActorRole, AuditEntry, AuditVerifyResult, ToolName, Verdict } from '@/lib/verigate/types';
import {
  CopyButton,
  FocusTrapDialog,
  formatShortHash,
  InlineErrorBanner,
  VerdictBadge,
} from './primitives';

const VERDICT_FILTER: ('ALL' | Verdict)[] = ['ALL', 'APPROVE', 'MODIFY', 'ESCALATE', 'BLOCK'];
const TOOL_FILTER: ('ALL' | ToolName)[] = [
  'ALL',
  'send_email',
  'query_database',
  'delete_records',
  'issue_refund',
  'read_or_share_file',
];
const ROLE_FILTER: ('ALL' | ActorRole)[] = [
  'ALL',
  'intern',
  'support_agent',
  'engineer',
  'finance_ops',
  'admin',
];

export function AuditLedgerView() {
  const {
    state,
    verifyChain,
    setTamperSimulationActive,
  } = useVeriGateStore();

  const [search, setSearch] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | Verdict>('ALL');
  const [toolFilter, setToolFilter] = useState<'ALL' | ToolName>('ALL');
  const [roleFilter, setRoleFilter] = useState<'ALL' | ActorRole>('ALL');

  const [selectedEntry, setSelectedEntry] = useState<AuditEntry | null>(null);
  const [tamperedEntries, setTamperedEntries] = useState<AuditEntry[] | null>(null);
  const [tamperInfo, setTamperInfo] = useState<{
    index: number;
    field: string;
    before: string;
    after: string;
    result: AuditVerifyResult;
  } | null>(null);
  const [manualVerifyResult, setManualVerifyResult] = useState<AuditVerifyResult | null>(null);
  const [verifyError, setVerifyError] = useState<{ code: string; message: string } | null>(null);

  const displayedEntries = tamperedEntries ?? state.auditEntries;
  const activeVerifyResult = tamperedEntries ? tamperInfo?.result ?? null : manualVerifyResult ?? state.chainStatus;

  const filteredEntries = useMemo(() => {
    const q = search.trim().toLowerCase();
    return displayedEntries.filter((e) => {
      if (verdictFilter !== 'ALL' && e.verdict !== verdictFilter) return false;
      if (toolFilter !== 'ALL' && e.toolName !== toolFilter) return false;
      if (roleFilter !== 'ALL' && e.actorRole !== roleFilter) return false;
      if (!q) return true;
      return (
        e.id.toLowerCase().includes(q) ||
        e.sessionId.toLowerCase().includes(q) ||
        e.explanation.toLowerCase().includes(q) ||
        e.entryHash.toLowerCase().includes(q) ||
        e.policyIds.some((p) => p.toLowerCase().includes(q))
      );
    });
  }, [displayedEntries, roleFilter, search, toolFilter, verdictFilter]);

  async function handleVerifyChain() {
    setVerifyError(null);
    try {
      const res = await verifyChain(tamperedEntries ?? undefined);
      if (tamperedEntries && tamperInfo) {
        setTamperInfo({ ...tamperInfo, result: res });
      } else {
        setManualVerifyResult(res);
      }
    } catch (err) {
      const e = err as { code?: string; message?: string };
      setVerifyError({
        code: e.code ?? 'AUDIT_VERIFY_ERROR',
        message: e.message ?? 'Failed to verify audit chain.',
      });
    }
  }

  async function handleSimulateTamper() {
    if (state.auditEntries.length === 0) return;
    setVerifyError(null);
    // Work strictly on a temporary clone — never corrupt persisted state
    const clone = structuredClone(state.auditEntries);
    const targetIdx = clone.length > 1 ? 1 : 0;
    const target = clone[targetIdx];
    const before = target.explanation;
    const lastChar = before[before.length - 1] ?? 'a';
    const flippedChar = lastChar === 'X' ? 'Y' : 'X';
    const after =
      before.length > 0 ? before.slice(0, -1) + flippedChar : flippedChar;
    target.explanation = after;

    setTamperedEntries(clone);
    setTamperSimulationActive(true);
    try {
      const result = await verifyChain(clone);
      setTamperInfo({
        index: targetIdx,
        field: 'explanation',
        before: lastChar,
        after: flippedChar,
        result,
      });
    } catch (err) {
      const e = err as { code?: string; message?: string };
      setVerifyError({
        code: e.code ?? 'TAMPER_VERIFY_ERROR',
        message: e.message ?? 'Failed to verify tampered copy.',
      });
    }
  }

  async function handleRestore() {
    setTamperedEntries(null);
    setTamperInfo(null);
    setTamperSimulationActive(false);
    setVerifyError(null);
    const res = await verifyChain();
    setManualVerifyResult(res);
  }

  function handleExportJson() {
    const blob = new Blob([JSON.stringify(state.auditEntries, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `verigate-audit-chain-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="p-4 lg:p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border-default pb-3">
        <div>
          <h1 className="text-[20px] font-semibold tracking-tight text-text-primary leading-tight">
            Tamper-Evident Audit Ledger
          </h1>
          <p className="text-xs text-text-secondary mt-0.5">
            Append-only SHA-256 hash chain over canonicalized redacted decision records.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void handleVerifyChain()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-border-default bg-surface text-text-primary hover:border-border-strong cursor-pointer"
          >
            {activeVerifyResult?.intact === false ? (
              <Unlock size={15} strokeWidth={1.5} className="text-block-text" />
            ) : (
              <Lock size={15} strokeWidth={1.5} className="text-brass" />
            )}
            <span>Verify Hash Chain</span>
          </button>

          {!tamperedEntries ? (
            <button
              type="button"
              disabled={state.auditEntries.length === 0}
              onClick={() => void handleSimulateTamper()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-block-border bg-block-fill text-block-text hover:border-block-text disabled:opacity-40 cursor-pointer"
            >
              <ShieldAlert size={15} strokeWidth={1.5} />
              <span>Simulate Tamper</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={() => void handleRestore()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-md bg-cta-bg text-cta-text hover:bg-cta-hover cursor-pointer"
            >
              <RotateCcw size={15} strokeWidth={1.5} />
              <span>Restore</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-border-default bg-surface text-text-secondary hover:text-text-primary hover:border-border-strong cursor-pointer"
          >
            <Download size={15} strokeWidth={1.5} />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {/* Chain status banner */}
      {tamperedEntries && tamperInfo ? (
        <div className="border border-block-border bg-block-fill rounded-md px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <Unlock size={15} strokeWidth={1.5} className="text-block-text shrink-0 mt-0.5" />
            <div className="text-xs">
              <div className="font-mono font-semibold text-block-text uppercase">
                SIMULATED TAMPER DETECTED — BROKEN AT BLOCK #{tamperInfo.result.brokenAtIndex}
              </div>
              <p className="text-text-secondary mt-0.5 font-mono text-[11px]">
                Temporary copy modified at entry #{tamperInfo.index}.{tamperInfo.field}:{' '}
                <span className="text-diff-del-text">&apos;{tamperInfo.before}&apos;</span> →{' '}
                <span className="text-diff-add-text">&apos;{tamperInfo.after}&apos;</span>. Persisted chain is untouched; new appends paused until Restore.
              </p>
            </div>
          </div>
        </div>
      ) : activeVerifyResult ? (
        <div
          className={`border rounded-md px-3.5 py-2 flex flex-wrap items-center justify-between gap-2 text-xs font-mono ${
            activeVerifyResult.intact
              ? 'border-border-default bg-panel text-text-primary'
              : 'border-block-border bg-block-fill text-block-text'
          }`}
        >
          <span className="inline-flex items-center gap-2">
            {activeVerifyResult.intact ? (
              <Lock size={14} strokeWidth={1.5} className="text-brass" />
            ) : (
              <Unlock size={14} strokeWidth={1.5} className="text-block-text" />
            )}
            <span>
              {activeVerifyResult.intact
                ? `CHAIN INTACT — ${activeVerifyResult.totalBlocks} blocks verified from genesis`
                : `CHAIN BROKEN AT INDEX ${activeVerifyResult.brokenAtIndex}`}
            </span>
          </span>
          <span className="text-[11px] text-text-muted tabular-nums">
            SHA-256 linked ledger
          </span>
        </div>
      ) : null}

      {verifyError && (
        <InlineErrorBanner code={verifyError.code} message={verifyError.message} />
      )}

      {/* Unified hairline search & filter bar */}
      <div className="border border-border-default bg-panel rounded-md flex flex-wrap items-center divide-y sm:divide-y-0 sm:divide-x divide-border-default overflow-hidden">
        <div className="relative flex-1 min-w-[200px]">
          <Search
            size={14}
            strokeWidth={1.5}
            className="absolute left-3 top-1/2 -translate-y-1/2 text-text-secondary pointer-events-none"
          />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search session, policy, hash, explanation..."
            className="w-full h-[36px] pl-9 pr-3 text-xs bg-transparent text-text-primary placeholder:text-text-muted focus:outline-none"
          />
        </div>

        <select
          value={verdictFilter}
          onChange={(e) => setVerdictFilter(e.target.value as 'ALL' | Verdict)}
          aria-label="Filter by verdict"
          className="h-[36px] px-3 text-xs font-mono bg-transparent text-text-primary cursor-pointer"
        >
          {VERDICT_FILTER.map((v) => (
            <option key={v} value={v} className="bg-panel text-text-primary">
              Verdict: {v}
            </option>
          ))}
        </select>

        <select
          value={toolFilter}
          onChange={(e) => setToolFilter(e.target.value as 'ALL' | ToolName)}
          aria-label="Filter by tool"
          className="h-[36px] px-3 text-xs font-mono bg-transparent text-text-primary cursor-pointer"
        >
          {TOOL_FILTER.map((t) => (
            <option key={t} value={t} className="bg-panel text-text-primary">
              Tool: {t}
            </option>
          ))}
        </select>

        <select
          value={roleFilter}
          onChange={(e) => setRoleFilter(e.target.value as 'ALL' | ActorRole)}
          aria-label="Filter by role"
          className="h-[36px] px-3 text-xs font-mono bg-transparent text-text-primary cursor-pointer"
        >
          {ROLE_FILTER.map((r) => (
            <option key={r} value={r} className="bg-panel text-text-primary">
              Role: {r}
            </option>
          ))}
        </select>
      </div>

      {/* 40px row table */}
      <div className="border border-border-default bg-panel rounded-md overflow-x-auto vg-scroll">
        <table className="w-full text-left border-collapse min-w-[960px]">
          <thead>
            <tr className="h-[36px] border-b border-border-default bg-surface font-sans text-[11px] font-medium tracking-[0.04em] text-[#A1A1AA]">
              <th className="px-3 font-medium">#</th>
              <th className="px-3 font-medium">Time</th>
              <th className="px-3 font-medium">Session</th>
              <th className="px-3 font-medium">Role</th>
              <th className="px-3 font-medium">Tool</th>
              <th className="px-3 font-medium">Verdict</th>
              <th className="px-3 font-medium">Risk</th>
              <th className="px-3 font-medium">Policies</th>
              <th className="px-3 font-medium">Hash Chain</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border-subtle font-mono text-[11px] tabular-nums">
            {filteredEntries.map((entry) => {
              const isBroken = activeVerifyResult?.brokenAtIndex === entry.index;
              return (
                <tr
                  key={`${entry.index}-${entry.id}`}
                  onClick={() => setSelectedEntry(entry)}
                  className={`h-[40px] cursor-pointer ${
                    isBroken
                      ? 'bg-block-fill text-block-text'
                      : 'hover:bg-surface/70 text-text-primary'
                  }`}
                >
                  <td className="px-3 whitespace-nowrap">{entry.index}</td>
                  <td className="px-3 text-text-secondary whitespace-nowrap">
                    {entry.timestamp.slice(11, 19)}Z
                  </td>
                  <td className="px-3 text-text-secondary max-w-[140px] truncate">
                    {entry.sessionId}
                  </td>
                  <td className="px-3 text-text-secondary whitespace-nowrap">{entry.actorRole}</td>
                  <td className="px-3 whitespace-nowrap">{entry.toolName}</td>
                  <td className="px-3 whitespace-nowrap">
                    <VerdictBadge verdict={entry.verdict} size="xs" />
                  </td>
                  <td className="px-3 whitespace-nowrap">{entry.riskScore}</td>
                  <td className="px-3 text-text-secondary whitespace-nowrap">
                    {entry.policyIds.length > 0 ? entry.policyIds.join(', ') : '—'}
                  </td>
                  <td className="px-3 text-text-muted whitespace-nowrap">
                    {formatShortHash(entry.prevHash)} →{' '}
                    <span className={isBroken ? 'text-block-text font-semibold' : 'text-text-primary'}>
                      {formatShortHash(entry.entryHash)}
                    </span>
                  </td>
                </tr>
              );
            })}
            {filteredEntries.length === 0 && (
              <tr className="h-[64px]">
                <td colSpan={9} className="px-3 text-center text-xs text-text-muted font-sans">
                  No audit entries match the current filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Entry detail drawer */}
      <FocusTrapDialog
        open={Boolean(selectedEntry)}
        onClose={() => setSelectedEntry(null)}
        title={selectedEntry ? `Audit Block #${selectedEntry.index}` : 'Audit Entry'}
        subtitle={selectedEntry ? `${selectedEntry.toolName} · ${selectedEntry.timestamp}` : undefined}
        variant="drawer"
        widthClass="max-w-[520px]"
      >
        {selectedEntry && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <VerdictBadge verdict={selectedEntry.verdict} />
              <span className="font-mono text-xs tabular-nums text-text-secondary">
                Risk {selectedEntry.riskScore}/100 · {selectedEntry.owaspTag}
              </span>
            </div>

            <div className="space-y-2 text-[11px] font-mono">
              <div className="border border-border-default bg-surface rounded-md p-2.5 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-text-muted uppercase">prevHash</span>
                  <CopyButton value={selectedEntry.prevHash} label="Copy" />
                </div>
                <div className="text-text-secondary break-all">{selectedEntry.prevHash}</div>
              </div>
              <div className="border border-border-default bg-surface rounded-md p-2.5 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-text-muted uppercase">entryHash</span>
                  <CopyButton value={selectedEntry.entryHash} label="Copy" />
                </div>
                <div className="text-text-primary break-all">{selectedEntry.entryHash}</div>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[10px] uppercase tracking-wider text-text-muted">
                  Full Canonical Record JSON
                </span>
                <CopyButton
                  value={JSON.stringify(selectedEntry, null, 2)}
                  label="Copy JSON"
                />
              </div>
              <pre className="bg-canvas border border-border-default rounded-md p-3 text-[11px] font-mono text-text-primary overflow-x-auto vg-scroll">
                <code>{JSON.stringify(selectedEntry, null, 2)}</code>
              </pre>
            </div>
          </div>
        )}
      </FocusTrapDialog>
    </div>
  );
}
