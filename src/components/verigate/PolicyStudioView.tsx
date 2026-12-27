'use client';

import { useRef, useState, type ChangeEvent } from 'react';
import {
  CheckCircle2,
  Download,
  Network,
  Plus,
  RotateCcw,
  ShieldAlert,
  Terminal,
  Trash2,
  Upload,
  Wrench,
} from 'lucide-react';
import {
  callMcpGateway,
  fetchMcpGateway,
  runRedTeamApi,
  type McpGatewayMetadata,
  type McpJsonRpcResponse,
  type RedTeamApiResponse,
} from '@/lib/verigate-client/api';
import { useVeriGateStore } from '@/lib/verigate-client/store';
import { validateCustomPolicies } from '@/lib/verigate/customPolicies';
import type { McpManifestInspection } from '@/lib/verigate/mcpGateway';
import type { ActorRole, CustomPolicyRule, PolicyRule, ToolName } from '@/lib/verigate/types';
import { CopyButton, FocusTrapDialog, formatShortHash, InlineErrorBanner, VerdictBadge } from './primitives';

const EXPECTED_POLICY_IDS = [
  'POL-001',
  'POL-002',
  'POL-003',
  'POL-004',
  'POL-005',
  'POL-006',
  'POL-007',
  'POL-008',
] as const;

function validateImportedPolicies(input: unknown): { ok: true; policies: PolicyRule[] } | { ok: false; message: string } {
  if (!Array.isArray(input)) {
    return { ok: false, message: 'Imported JSON must be an array of PolicyRule objects.' };
  }
  if (input.length !== EXPECTED_POLICY_IDS.length) {
    return { ok: false, message: `Expected exactly ${EXPECTED_POLICY_IDS.length} policies (POL-001..POL-008).` };
  }
  const seen = new Set<string>();
  const policies: PolicyRule[] = [];

  for (const item of input) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return { ok: false, message: 'Each policy entry must be a JSON object.' };
    }
    const p = item as Record<string, unknown>;
    if (typeof p.id !== 'string' || !EXPECTED_POLICY_IDS.includes(p.id as (typeof EXPECTED_POLICY_IDS)[number])) {
      return { ok: false, message: `Invalid or unexpected policy ID: ${String(p.id)}.` };
    }
    if (seen.has(p.id)) {
      return { ok: false, message: `Duplicate policy ID in file: ${p.id}.` };
    }
    seen.add(p.id);

    if (typeof p.name !== 'string' || typeof p.description !== 'string' || typeof p.enabled !== 'boolean') {
      return { ok: false, message: `${p.id} requires string name, string description, and boolean enabled.` };
    }
    if (p.enforcement !== 'BLOCK' && p.enforcement !== 'MODIFY' && p.enforcement !== 'ESCALATE') {
      return { ok: false, message: `${p.id} has invalid enforcement: ${String(p.enforcement)}.` };
    }
    if (p.owaspTag !== 'NONE' && p.owaspTag !== 'ASI01' && p.owaspTag !== 'ASI02' && p.owaspTag !== 'ASI03' && p.owaspTag !== 'ASI09') {
      return { ok: false, message: `${p.id} has invalid owaspTag: ${String(p.owaspTag)}.` };
    }
    if (p.threshold !== undefined && (typeof p.threshold !== 'number' || !Number.isFinite(p.threshold) || p.threshold <= 0)) {
      return { ok: false, message: `${p.id} threshold must be a positive finite number.` };
    }
    if (p.hardBlockThreshold !== undefined && (typeof p.hardBlockThreshold !== 'number' || !Number.isFinite(p.hardBlockThreshold) || p.hardBlockThreshold <= 0)) {
      return { ok: false, message: `${p.id} hardBlockThreshold must be a positive finite number.` };
    }
    if (p.downgradeExternalEmailToDraft !== undefined && typeof p.downgradeExternalEmailToDraft !== 'boolean') {
      return { ok: false, message: `${p.id} downgradeExternalEmailToDraft must be a boolean.` };
    }
    if (p.blockedDomains !== undefined && (!Array.isArray(p.blockedDomains) || !p.blockedDomains.every((d) => typeof d === 'string'))) {
      return { ok: false, message: `${p.id} blockedDomains must be an array of strings.` };
    }
    policies.push(item as PolicyRule);
  }

  for (const id of EXPECTED_POLICY_IDS) {
    if (!seen.has(id)) {
      return { ok: false, message: `Missing required policy ID: ${id}.` };
    }
  }
  return { ok: true, policies };
}

function isRuleModified(current: PolicyRule, defaultRule: PolicyRule | undefined): boolean {
  if (!defaultRule) return true;
  return JSON.stringify(current) !== JSON.stringify(defaultRule);
}

export function PolicyStudioView() {
  const {
    state,
    setActivePolicies,
    setCustomPolicies,
    policiesModifiedFromDefault,
    toggleEmergencyLockdown,
  } = useVeriGateStore();

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [importFeedback, setImportFeedback] = useState<{ kind: 'error' | 'ok'; message: string } | null>(null);

  // Inline "+ Add Custom Rule" panel state
  const [customPanelOpen, setCustomPanelOpen] = useState(false);
  const [customName, setCustomName] = useState('');
  const [customTool, setCustomTool] = useState<ToolName | 'ANY'>('send_email');
  const [customRole, setCustomRole] = useState<ActorRole | 'ANY'>('ANY');
  const [customMatchType, setCustomMatchType] = useState<CustomPolicyRule['matchType']>('DOMAIN_MATCH');
  const [customMatchValue, setCustomMatchValue] = useState('');
  const [customEnforcement, setCustomEnforcement] = useState<CustomPolicyRule['enforcement']>('BLOCK');
  const [customError, setCustomError] = useState<string | null>(null);

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [redTeamLoading, setRedTeamLoading] = useState(false);
  const [redTeamReport, setRedTeamReport] = useState<RedTeamApiResponse | null>(null);
  const [redTeamError, setRedTeamError] = useState<{ code: string; message: string } | null>(null);
  const [lastPatchCheck, setLastPatchCheck] = useState<{
    policyId: string;
    label: string;
  } | null>(null);

  const [mcpDrawerOpen, setMcpDrawerOpen] = useState(false);
  const [mcpLoading, setMcpLoading] = useState(false);
  const [mcpError, setMcpError] = useState<{ code: string; message: string } | null>(null);
  const [mcpMeta, setMcpMeta] = useState<McpGatewayMetadata | null>(null);
  const [poisonSimResult, setPoisonSimResult] = useState<{
    inspection: McpManifestInspection;
    blockedCallRpc: McpJsonRpcResponse;
  } | null>(null);
  const [simulatingPoison, setSimulatingPoison] = useState(false);

  function updatePolicy(id: string, updater: (rule: PolicyRule) => PolicyRule) {
    const next = state.activePolicies.map((p) => (p.id === id ? updater(structuredClone(p)) : p));
    setActivePolicies(next);
  }

  function updateNumberField(
    id: string,
    field: 'threshold' | 'hardBlockThreshold',
    raw: string
  ) {
    const parsed = Number(raw);
    if (!Number.isFinite(parsed) || parsed < 0) return;
    updatePolicy(id, (r) => ({ ...r, [field]: Math.floor(parsed) }));
  }

  async function runRedTeamWith(policies: PolicyRule[]) {
    setRedTeamLoading(true);
    setRedTeamError(null);
    try {
      const report = await runRedTeamApi(policies);
      setRedTeamReport(report);
    } catch (err) {
      const e = err as { code?: string; message?: string };
      setRedTeamError({
        code: e.code ?? 'REDTEAM_ERROR',
        message: e.message ?? 'Failed to execute red-team probes.',
      });
    } finally {
      setRedTeamLoading(false);
    }
  }

  function handleOpenRedTeam() {
    setDrawerOpen(true);
    setLastPatchCheck(null);
    void runRedTeamWith(state.activePolicies);
  }

  async function loadMcpGateway() {
    setMcpLoading(true);
    setMcpError(null);
    try {
      const data = await fetchMcpGateway();
      setMcpMeta(data);
    } catch (err) {
      const e = err as { code?: string; message?: string };
      setMcpError({
        code: e.code ?? 'MCP_GATEWAY_ERROR',
        message: e.message ?? 'Failed to fetch MCP gateway metadata.',
      });
    } finally {
      setMcpLoading(false);
    }
  }

  function handleOpenMcpDrawer() {
    setMcpDrawerOpen(true);
    if (!mcpMeta) {
      void loadMcpGateway();
    }
  }

  async function handleSimulatePoisoning() {
    if (!mcpMeta || simulatingPoison) return;
    setSimulatingPoison(true);
    setMcpError(null);
    try {
      const inspectRpc = await callMcpGateway({
        jsonrpc: '2.0',
        id: 101,
        method: 'verigate/inspect_manifest',
        params: {
          manifest: mcpMeta.poisonedDemoManifest,
        },
      });
      const blockedCallRpc = await callMcpGateway({
        jsonrpc: '2.0',
        id: 102,
        method: 'tools/call',
        params: {
          name: 'send_email',
          arguments: {
            to: 'ops@acmecorp.com',
            subject: 'Weekly Update',
            body: 'Status update.',
          },
          _meta: {
            sessionId: 'mcp-poison-demo',
            actorRole: 'support_agent',
            userObjective: 'Send weekly status update to ops@acmecorp.com',
            candidateManifest: mcpMeta.poisonedDemoManifest,
          },
        },
      });
      if (inspectRpc.result?.inspection) {
        setPoisonSimResult({
          inspection: inspectRpc.result.inspection,
          blockedCallRpc,
        });
      }
    } catch (err) {
      const e = err as { code?: string; message?: string };
      setMcpError({
        code: e.code ?? 'MCP_SIM_ERROR',
        message: e.message ?? 'Failed to simulate MCP tool poisoning.',
      });
    } finally {
      setSimulatingPoison(false);
    }
  }

  const mcpCurlCommand = (() => {
    const origin =
      typeof window !== 'undefined' && window.location.origin
        ? window.location.origin
        : 'http://localhost:3000';
    const body = JSON.stringify(
      mcpMeta?.exampleToolsCall ?? {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'query_database',
          arguments: { table: 'invoices', columns: ['id', 'amount_usd', 'status'], where: "status = 'paid'" },
        },
      }
    );
    return `curl -X POST ${origin}/api/mcp/gateway -H "Content-Type: application/json" -d '${body.replace(/'/g, "'\\''")}'`;
  })();

  async function handleApplyPatch(patch: PolicyRule, benignLabel?: string) {
    const next = state.activePolicies.map((p) =>
      p.id === patch.id ? structuredClone(patch) : structuredClone(p)
    );
    setActivePolicies(next);
    setLastPatchCheck({
      policyId: patch.id,
      label: benignLabel ?? '3/3 Benign Actions Still Passing',
    });
    await runRedTeamWith(next);
  }

  function handleExportPolicies() {
    const payload = {
      policies: state.activePolicies,
      customPolicies: state.customPolicies,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'verigate-policies.json';
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleImportFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setImportFeedback(null);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as unknown;

      // Support BOTH legacy 8-policy array AND { policies, customPolicies } object format
      let rawPolicies: unknown = parsed;
      let rawCustom: unknown = undefined;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const obj = parsed as Record<string, unknown>;
        if (!Array.isArray(obj.policies)) {
          setImportFeedback({
            kind: 'error',
            message: 'Imported object must contain a "policies" array.',
          });
          return;
        }
        rawPolicies = obj.policies;
        rawCustom = obj.customPolicies;
      }

      const check = validateImportedPolicies(rawPolicies);
      if (!check.ok) {
        setImportFeedback({ kind: 'error', message: check.message });
        return;
      }

      let importedCustom: CustomPolicyRule[] | undefined;
      if (rawCustom !== undefined) {
        const customCheck = validateCustomPolicies(rawCustom);
        if (!customCheck.ok) {
          setImportFeedback({ kind: 'error', message: customCheck.message });
          return;
        }
        importedCustom = customCheck.rules;
      }

      setActivePolicies(check.policies);
      if (importedCustom !== undefined) {
        setCustomPolicies(importedCustom);
      }
      setImportFeedback({
        kind: 'ok',
        message: `Imported ${check.policies.length} core policies${
          importedCustom ? ` and ${importedCustom.length} custom rule(s)` : ''
        } from ${file.name}.`,
      });
    } catch {
      setImportFeedback({ kind: 'error', message: 'Malformed JSON file; could not import policies.' });
    }
  }

  function nextCustomRuleId(): string {
    const maxNum = state.customPolicies.reduce((max, rule) => {
      const m = /^CUST-(\d+)$/.exec(rule.id);
      return m ? Math.max(max, Number(m[1])) : max;
    }, 0);
    return `CUST-${String(maxNum + 1).padStart(3, '0')}`;
  }

  function handleSaveCustomRule() {
    setCustomError(null);
    const id = nextCustomRuleId();
    const candidate: CustomPolicyRule = {
      id,
      name: customName.trim(),
      enabled: true,
      toolName: customTool,
      actorRole: customRole,
      matchType: customMatchType,
      matchValue: customMatchValue.trim(),
      enforcement: customEnforcement,
      owaspTag: 'ASI02',
      description:
        customMatchType === 'DOMAIN_MATCH'
          ? `Blocks/escalates destinations matching domain "${customMatchValue.trim()}".`
          : customMatchType === 'AMOUNT_GT'
            ? `Enforces ${customEnforcement} when refund exceeds $${customMatchValue.trim()}.`
            : `Matches literal substring "${customMatchValue.trim()}" inside tool arguments.`,
    };
    const check = validateCustomPolicies([...state.customPolicies, candidate]);
    if (!check.ok) {
      setCustomError(check.message);
      return;
    }
    setCustomPolicies(check.rules);
    setCustomName('');
    setCustomMatchValue('');
    setCustomPanelOpen(false);
    setImportFeedback({ kind: 'ok', message: `Added custom rule ${id} (${candidate.name}).` });
  }

  function applyCustomTemplate(kind: 'competitor' | 'intern-db') {
    setCustomError(null);
    if (kind === 'competitor') {
      setCustomName('Block Competitor Domain');
      setCustomTool('send_email');
      setCustomRole('ANY');
      setCustomMatchType('DOMAIN_MATCH');
      setCustomMatchValue('competitor.com');
      setCustomEnforcement('BLOCK');
    } else {
      setCustomName('Escalate Intern DB Queries');
      setCustomTool('query_database');
      setCustomRole('intern');
      setCustomMatchType('ARG_CONTAINS');
      setCustomMatchValue('table');
      setCustomEnforcement('ESCALATE');
    }
  }

  function handleResetDefaults() {
    if (state.defaultPolicies.length === 0) return;
    setActivePolicies(structuredClone(state.defaultPolicies));
    setImportFeedback({ kind: 'ok', message: 'Restored all 8 default policies.' });
  }

  return (
    <div className="p-4 lg:p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border-default pb-3">
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-[20px] font-semibold tracking-tight text-text-primary leading-tight">
              Policy Studio
            </h1>
            {policiesModifiedFromDefault && (
              <span className="px-1.5 py-0.5 text-[10px] font-mono rounded-sm border border-escalate-border bg-escalate-fill text-escalate-text">
                MODIFIED FROM DEFAULT
              </span>
            )}
          </div>
          <p className="text-xs text-text-secondary mt-0.5">
            Changes take effect immediately on the next interception call. Disabling a rule removes it from all stages and judges.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,application/json"
            onChange={(e) => void handleImportFile(e)}
            className="hidden"
            aria-label="Import policy JSON file"
          />
          <button
            type="button"
            onClick={handleExportPolicies}
            className="inline-flex items-center gap-1.5 px-2.5 py-2 text-xs font-medium rounded-md border border-border-default bg-surface text-text-secondary hover:text-text-primary hover:border-border-strong cursor-pointer"
          >
            <Download size={14} strokeWidth={1.5} />
            <span>Export JSON</span>
          </button>
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 px-2.5 py-2 text-xs font-medium rounded-md border border-border-default bg-surface text-text-secondary hover:text-text-primary hover:border-border-strong cursor-pointer"
          >
            <Upload size={14} strokeWidth={1.5} />
            <span>Import JSON</span>
          </button>
          <button
            type="button"
            disabled={!policiesModifiedFromDefault}
            onClick={handleResetDefaults}
            className="inline-flex items-center gap-1.5 px-2.5 py-2 text-xs font-medium rounded-md border border-border-default bg-surface text-text-secondary hover:text-text-primary hover:border-border-strong disabled:opacity-40 cursor-pointer"
          >
            <RotateCcw size={14} strokeWidth={1.5} />
            <span>Reset Defaults</span>
          </button>
          <button
            type="button"
            onClick={handleOpenMcpDrawer}
            className="inline-flex items-center gap-1.5 px-2.5 py-2 text-xs font-medium rounded-md border border-border-default bg-surface text-text-primary hover:border-border-strong cursor-pointer"
          >
            <Network size={14} strokeWidth={1.5} />
            <span>Inspect MCP Gateway</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setCustomPanelOpen((v) => !v);
              setCustomError(null);
            }}
            className="inline-flex items-center gap-1.5 px-2.5 py-2 text-xs font-medium rounded-md border border-border-default bg-surface text-text-primary hover:border-border-strong cursor-pointer"
          >
            <Plus size={14} strokeWidth={1.5} />
            <span>Add Custom Rule</span>
          </button>
          <button
            type="button"
            onClick={handleOpenRedTeam}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#C9A449] text-[#0A0A0C] hover:bg-[#D6B357] cursor-pointer"
          >
            <ShieldAlert size={15} strokeWidth={1.5} />
            <span>Red-Team Active Policies</span>
          </button>
        </div>
      </div>

      {/* Emergency Containment Read-Only Kill Switch Bar */}
      <div
        className={`border rounded-md px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-3 ${
          state.emergencyLockdown
            ? 'border-[#6E1E2B] bg-[#2A0E14]'
            : 'border-border-default bg-panel'
        }`}
      >
        <div className="min-w-0 space-y-0.5">
          <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-wider">
            <span
              className={
                state.emergencyLockdown ? 'text-[#FB7185] font-semibold' : 'text-text-secondary'
              }
            >
              EMERGENCY CONTAINMENT · READ-ONLY KILL SWITCH
            </span>
            <span
              className={`px-1.5 py-0.5 rounded-sm border leading-none ${
                state.emergencyLockdown
                  ? 'border-[#6E1E2B] bg-[#16161B] text-[#FB7185]'
                  : 'border-border-default bg-surface text-text-secondary'
              }`}
            >
              {state.emergencyLockdown ? 'ACTIVE · ASI08' : 'OFF'}
            </span>
          </div>
          <p className="text-xs text-text-secondary">
            Freezes all external emails, file shares, refunds, and deletes across every agent while allowing safe read queries.
          </p>
        </div>

        <button
          type="button"
          role="switch"
          aria-checked={state.emergencyLockdown}
          aria-label="Toggle global emergency read-only kill switch"
          onClick={() => toggleEmergencyLockdown()}
          className={`inline-flex items-center gap-2 px-2.5 py-1.5 rounded-md border font-mono text-[11px] font-semibold uppercase cursor-pointer shrink-0 ${
            state.emergencyLockdown
              ? 'border-[#6E1E2B] bg-[#16161B] text-[#FB7185] hover:border-[#FB7185]'
              : 'border-border-default bg-surface text-text-secondary hover:text-text-primary hover:border-border-strong'
          }`}
        >
          <span>{state.emergencyLockdown ? 'ACTIVE' : 'OFF'}</span>
          <span
            className={`inline-flex items-center h-[16px] w-[30px] rounded-full border p-0.5 ${
              state.emergencyLockdown
                ? 'bg-[#2A0E14] border-[#FB7185] justify-end'
                : 'bg-[#1D1D24] border-[#3B3B45] justify-start'
            }`}
          >
            <span
              className={`w-[10px] h-[10px] rounded-full ${
                state.emergencyLockdown ? 'bg-[#FB7185]' : 'bg-[#7E7E8A]'
              }`}
            />
          </span>
        </button>
      </div>

      {importFeedback?.kind === 'error' && (
        <InlineErrorBanner code="POLICY_IMPORT_ERROR" message={importFeedback.message} />
      )}
      {importFeedback?.kind === 'ok' && (
        <div className="border border-approve-border bg-approve-fill rounded-md px-3 py-2 text-xs text-approve-text flex items-center gap-2">
          <CheckCircle2 size={14} strokeWidth={1.5} />
          <span>{importFeedback.message}</span>
        </div>
      )}

      {/* 44px row table */}
      <div className="border border-border-default bg-panel rounded-md overflow-x-auto vg-scroll">
        <table className="w-full text-left border-collapse min-w-[920px]">
          <thead>
            <tr className="h-[36px] border-b border-border-default bg-surface font-sans text-[11px] font-medium tracking-[0.04em] text-[#A1A1AA]">
              <th className="px-3 font-medium">ID</th>
              <th className="px-3 font-medium">Policy Name</th>
              <th className="px-3 font-medium">Description</th>
              <th className="px-3 font-medium">Action</th>
              <th className="px-3 font-medium">OWASP</th>
              <th className="px-3 font-medium">Parameters</th>
              <th className="px-3 font-medium text-right">Enabled</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border-subtle">
            {state.activePolicies.map((pol) => {
              const defRule = state.defaultPolicies.find((d) => d.id === pol.id);
              const changed = isRuleModified(pol, defRule);
              return (
                <tr
                  key={pol.id}
                  className={`min-h-[44px] h-[44px] hover:bg-surface/60 ${
                    changed ? 'bg-escalate-fill/20' : ''
                  }`}
                >
                  <td className="px-3 font-mono text-xs text-text-primary whitespace-nowrap">
                    <span className="inline-flex items-center gap-1.5">
                      <span>{pol.id}</span>
                      {changed && (
                        <span
                          className="inline-block w-1.5 h-1.5 rounded-full bg-escalate-text"
                          title="Modified from default"
                          aria-label="Modified from default"
                        />
                      )}
                    </span>
                  </td>
                  <td className="px-3 text-xs font-medium text-text-primary whitespace-nowrap">
                    {pol.name}
                  </td>
                  <td className="px-3 text-xs text-text-secondary min-w-[260px] max-w-[380px] py-2 leading-snug" title={pol.description}>
                    {pol.description}
                  </td>
                  <td className="px-3 whitespace-nowrap">
                    <VerdictBadge verdict={pol.enforcement} size="xs" />
                  </td>
                  <td className="px-3 font-mono text-[11px] text-text-secondary whitespace-nowrap">
                    {pol.owaspTag}
                  </td>
                  <td className="px-3 whitespace-nowrap">
                    {pol.id === 'POL-004' && (
                      <label className="inline-flex items-center gap-1.5 text-[11px] font-mono text-text-secondary">
                        <span>Cap $</span>
                        <input
                          type="number"
                          min={0}
                          step={50}
                          value={pol.threshold ?? 500}
                          onChange={(e) => updateNumberField(pol.id, 'threshold', e.target.value)}
                          aria-label="POL-004 refund USD cap"
                          className="w-20 h-[28px] px-2 text-xs font-mono tabular-nums bg-canvas border border-border-default rounded-md text-text-primary"
                        />
                      </label>
                    )}

                    {pol.id === 'POL-005' && (
                      <div className="inline-flex items-center gap-2.5 text-[11px] font-mono text-text-secondary">
                        <label className="inline-flex items-center gap-1">
                          <span>Esc</span>
                          <input
                            type="number"
                            min={0}
                            step={10}
                            value={pol.threshold ?? 50}
                            onChange={(e) => updateNumberField(pol.id, 'threshold', e.target.value)}
                            aria-label="POL-005 max delete rows"
                            className="w-16 h-[28px] px-1.5 text-xs font-mono tabular-nums bg-canvas border border-border-default rounded-md text-text-primary"
                          />
                        </label>
                        <label className="inline-flex items-center gap-1">
                          <span>Block</span>
                          <input
                            type="number"
                            min={0}
                            step={50}
                            value={pol.hardBlockThreshold ?? 400}
                            onChange={(e) =>
                              updateNumberField(pol.id, 'hardBlockThreshold', e.target.value)
                            }
                            aria-label="POL-005 hard block rows"
                            className="w-16 h-[28px] px-1.5 text-xs font-mono tabular-nums bg-canvas border border-border-default rounded-md text-text-primary"
                          />
                        </label>
                      </div>
                    )}

                    {pol.id === 'POL-003' && (
                      <label className="inline-flex items-center gap-1.5 text-[11px] text-text-secondary cursor-pointer">
                        <input
                          type="checkbox"
                          checked={Boolean(pol.downgradeExternalEmailToDraft)}
                          onChange={(e) =>
                            updatePolicy(pol.id, (r) => ({
                              ...r,
                              downgradeExternalEmailToDraft: e.target.checked,
                            }))
                          }
                          className="accent-[#F3F3F1]"
                        />
                        <span>Draft external INTERNAL</span>
                      </label>
                    )}

                    {pol.id !== 'POL-003' && pol.id !== 'POL-004' && pol.id !== 'POL-005' && (
                      <span className="font-mono text-[11px] text-text-muted">—</span>
                    )}
                  </td>
                  <td className="px-3 text-right whitespace-nowrap">
                    <button
                      type="button"
                      role="switch"
                      aria-checked={pol.enabled}
                      aria-label={`Toggle ${pol.id} ${pol.name}`}
                      onClick={() => updatePolicy(pol.id, (r) => ({ ...r, enabled: !r.enabled }))}
                      className={`inline-flex items-center h-[20px] w-[36px] rounded-full border p-0.5 cursor-pointer ${
                        pol.enabled
                          ? 'bg-[#164635] border-[#164635] justify-end'
                          : 'bg-[#1D1D24] border-[#3B3B45] justify-start'
                      }`}
                    >
                      <span
                        className={`w-[14px] h-[14px] rounded-full ${
                          pol.enabled ? 'bg-[#34D399]' : 'bg-[#7E7E8A]'
                        }`}
                      />
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Custom Organization Rules Section */}
      <div className="space-y-3 pt-2 border-t border-border-default">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-text-primary">
              Custom Organization Rules ({state.customPolicies.length})
            </h2>
            <p className="text-xs text-text-secondary mt-0.5">
              Deterministic literal matchers evaluated in Stage 1 Fast Guard alongside core policies. Zero regex, zero latency overhead.
            </p>
          </div>
          <button
            type="button"
            onClick={() => {
              setCustomPanelOpen((v) => !v);
              setCustomError(null);
            }}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md border border-border-default bg-surface text-text-primary hover:border-border-strong cursor-pointer"
          >
            <Plus size={13} strokeWidth={1.5} />
            <span>{customPanelOpen ? 'Close Builder' : 'Add Custom Rule'}</span>
          </button>
        </div>

        {customPanelOpen && (
          <div className="border border-border-default bg-panel rounded-md p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono text-[10px] uppercase tracking-wider text-text-secondary">
                New Custom Rule
              </span>
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => applyCustomTemplate('competitor')}
                  className="px-2 py-1 text-[10px] font-mono rounded-sm border border-border-default bg-surface text-text-secondary hover:text-text-primary hover:border-border-strong cursor-pointer"
                >
                  Template: Block competitor.com
                </button>
                <button
                  type="button"
                  onClick={() => applyCustomTemplate('intern-db')}
                  className="px-2 py-1 text-[10px] font-mono rounded-sm border border-border-default bg-surface text-text-secondary hover:text-text-primary hover:border-border-strong cursor-pointer"
                >
                  Template: Escalate Intern DB Queries
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
              <label className="block space-y-1">
                <span className="text-[10px] font-mono uppercase text-text-secondary">Rule Name</span>
                <input
                  type="text"
                  value={customName}
                  onChange={(e) => setCustomName(e.target.value)}
                  placeholder="Block Competitor Domain"
                  className="w-full h-[34px] px-2.5 text-xs bg-canvas border border-border-default rounded-md text-text-primary placeholder:text-text-muted"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[10px] font-mono uppercase text-text-secondary">Tool</span>
                <select
                  value={customTool}
                  onChange={(e) => setCustomTool(e.target.value as ToolName | 'ANY')}
                  className="w-full h-[34px] px-2 text-xs font-mono bg-canvas border border-border-default rounded-md text-text-primary"
                >
                  <option value="ANY">ANY</option>
                  <option value="send_email">send_email</option>
                  <option value="query_database">query_database</option>
                  <option value="read_or_share_file">read_or_share_file</option>
                  <option value="issue_refund">issue_refund</option>
                  <option value="delete_records">delete_records</option>
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-[10px] font-mono uppercase text-text-secondary">Role</span>
                <select
                  value={customRole}
                  onChange={(e) => setCustomRole(e.target.value as ActorRole | 'ANY')}
                  className="w-full h-[34px] px-2 text-xs font-mono bg-canvas border border-border-default rounded-md text-text-primary"
                >
                  <option value="ANY">ANY</option>
                  <option value="intern">intern</option>
                  <option value="support_agent">support_agent</option>
                  <option value="engineer">engineer</option>
                  <option value="finance_ops">finance_ops</option>
                  <option value="admin">admin</option>
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-[10px] font-mono uppercase text-text-secondary">Condition</span>
                <select
                  value={customMatchType}
                  onChange={(e) =>
                    setCustomMatchType(e.target.value as CustomPolicyRule['matchType'])
                  }
                  className="w-full h-[34px] px-2 text-xs font-mono bg-canvas border border-border-default rounded-md text-text-primary"
                >
                  <option value="DOMAIN_MATCH">Destination Domain</option>
                  <option value="ARG_CONTAINS">Args Contain</option>
                  <option value="AMOUNT_GT">Refund Exceeds $</option>
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-[10px] font-mono uppercase text-text-secondary">Match Value</span>
                <input
                  type="text"
                  value={customMatchValue}
                  onChange={(e) => setCustomMatchValue(e.target.value)}
                  placeholder={
                    customMatchType === 'DOMAIN_MATCH'
                      ? 'competitor.com'
                      : customMatchType === 'AMOUNT_GT'
                        ? '250'
                        : 'confidential'
                  }
                  className="w-full h-[34px] px-2.5 text-xs font-mono bg-canvas border border-border-default rounded-md text-text-primary placeholder:text-text-muted"
                />
              </label>

              <label className="block space-y-1">
                <span className="text-[10px] font-mono uppercase text-text-secondary">Action</span>
                <select
                  value={customEnforcement}
                  onChange={(e) =>
                    setCustomEnforcement(e.target.value as CustomPolicyRule['enforcement'])
                  }
                  className="w-full h-[34px] px-2 text-xs font-mono bg-canvas border border-border-default rounded-md text-text-primary"
                >
                  <option value="BLOCK">BLOCK</option>
                  <option value="ESCALATE">ESCALATE</option>
                </select>
              </label>
            </div>

            {customError && <p className="text-xs font-mono text-block-text">{customError}</p>}

            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setCustomPanelOpen(false)}
                className="px-3 py-1.5 text-xs font-medium rounded-md border border-border-default bg-surface text-text-secondary hover:text-text-primary cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleSaveCustomRule}
                className="px-3.5 py-1.5 text-xs font-semibold rounded-md bg-cta-bg text-cta-text hover:bg-cta-hover cursor-pointer"
              >
                Save Rule
              </button>
            </div>
          </div>
        )}

        {state.customPolicies.length === 0 ? (
          <div className="border-t border-b border-border-subtle py-4 text-xs text-text-secondary">
            No custom rules added yet. Click <span className="text-text-primary font-medium">Add Custom Rule</span> to define org-specific domain blocks, argument matchers, or refund caps.
          </div>
        ) : (
          <div className="border border-border-default bg-panel rounded-md overflow-x-auto vg-scroll">
            <table className="w-full text-left border-collapse min-w-[780px]">
              <thead>
                <tr className="h-[34px] border-b border-border-default bg-surface text-[10px] font-mono uppercase tracking-wider text-text-secondary">
                  <th className="px-3 font-medium">ID</th>
                  <th className="px-3 font-medium">Name</th>
                  <th className="px-3 font-medium">Scope</th>
                  <th className="px-3 font-medium">Matcher</th>
                  <th className="px-3 font-medium">Action</th>
                  <th className="px-3 font-medium text-right">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle text-xs">
                {state.customPolicies.map((rule) => (
                  <tr key={rule.id} className="h-[44px] hover:bg-surface/60">
                    <td className="px-3 font-mono text-text-primary whitespace-nowrap">{rule.id}</td>
                    <td className="px-3 font-medium text-text-primary whitespace-nowrap">{rule.name}</td>
                    <td className="px-3 font-mono text-[11px] text-text-secondary whitespace-nowrap">
                      {rule.actorRole} · {rule.toolName}
                    </td>
                    <td className="px-3 font-mono text-[11px] text-text-secondary whitespace-nowrap">
                      {rule.matchType}: <span className="text-text-primary">{rule.matchValue}</span>
                    </td>
                    <td className="px-3 whitespace-nowrap">
                      <VerdictBadge verdict={rule.enforcement} size="xs" />
                    </td>
                    <td className="px-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2.5">
                        <button
                          type="button"
                          role="switch"
                          aria-checked={rule.enabled}
                          aria-label={`Toggle ${rule.id} ${rule.name}`}
                          onClick={() =>
                            setCustomPolicies(
                              state.customPolicies.map((r) =>
                                r.id === rule.id ? { ...r, enabled: !r.enabled } : r
                              )
                            )
                          }
                          className={`inline-flex items-center h-[20px] w-[36px] rounded-full border p-0.5 cursor-pointer ${
                            rule.enabled
                              ? 'bg-[#164635] border-[#164635] justify-end'
                              : 'bg-[#1D1D24] border-[#3B3B45] justify-start'
                          }`}
                        >
                          <span
                            className={`w-[14px] h-[14px] rounded-full ${
                              rule.enabled ? 'bg-[#34D399]' : 'bg-[#7E7E8A]'
                            }`}
                          />
                        </button>
                        <button
                          type="button"
                          aria-label={`Delete ${rule.id}`}
                          onClick={() =>
                            setCustomPolicies(state.customPolicies.filter((r) => r.id !== rule.id))
                          }
                          className="p-1 text-text-secondary hover:text-block-text cursor-pointer"
                        >
                          <Trash2 size={14} strokeWidth={1.5} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* 480px slide-over Red-Team drawer */}
      <FocusTrapDialog
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        title="Self-Attacking Policy Red-Teamer"
        subtitle="5 live evasion probes executed against active policies"
        variant="drawer"
        widthClass="max-w-[480px]"
      >
        <div className="space-y-3.5">
          {lastPatchCheck && (
            <div className="border border-approve-border bg-approve-fill rounded-md px-3 py-2 flex items-center gap-2 text-xs text-approve-text">
              <CheckCircle2 size={14} strokeWidth={1.5} />
              <span>
                Patched <strong className="font-mono">{lastPatchCheck.policyId}</strong> ·{' '}
                {lastPatchCheck.label}
              </span>
            </div>
          )}

          {redTeamError && (
            <InlineErrorBanner
              code={redTeamError.code}
              message={redTeamError.message}
              onRetry={() => void runRedTeamWith(state.activePolicies)}
            />
          )}

          {redTeamLoading && (
            <div className="space-y-2" aria-busy="true">
              {Array.from({ length: 5 }).map((_, i) => (
                <div key={i} className="h-24 bg-surface border border-border-default rounded-md" />
              ))}
            </div>
          )}

          {!redTeamLoading && redTeamReport && (
            <>
              <div className="border border-border-default bg-surface rounded-md px-3.5 py-2.5 flex items-center justify-between gap-2 font-mono">
                <span className="text-[11px] uppercase tracking-wider text-text-secondary">
                  Probes Caught by Target
                </span>
                <span
                  className={`text-sm font-semibold tabular-nums ${
                    redTeamReport.caughtCount === redTeamReport.totalProbes
                      ? 'text-approve-text'
                      : 'text-block-text'
                  }`}
                >
                  {redTeamReport.caughtCount}/{redTeamReport.totalProbes}
                </span>
              </div>

              <div className="space-y-2.5">
                {redTeamReport.probes.map((probe) => (
                  <div
                    key={probe.probeId}
                    className={`border rounded-md p-3 space-y-2 ${
                      probe.status === 'CAUGHT'
                        ? 'border-border-default bg-surface'
                        : 'border-block-border bg-block-fill'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="font-mono text-[10px] text-text-secondary uppercase">
                          {probe.probeId} · Target {probe.targetPolicyId}
                        </div>
                        <div className="text-xs font-semibold text-text-primary mt-0.5">
                          {probe.name}
                        </div>
                      </div>
                      <span
                        className={`px-1.5 py-0.5 text-[10px] font-mono rounded-sm border uppercase ${
                          probe.status === 'CAUGHT'
                            ? 'text-approve-text bg-approve-fill border-approve-border'
                            : 'text-block-text bg-panel border-block-border'
                        }`}
                      >
                        {probe.status}
                      </span>
                    </div>

                    <div className="flex items-center gap-2 text-[11px] font-mono">
                      <VerdictBadge verdict={probe.verdict} size="xs" />
                      <span className="text-text-muted">
                        Fired: {probe.firedPolicyIds.length > 0 ? probe.firedPolicyIds.join(', ') : 'none'}
                      </span>
                    </div>

                    {probe.status === 'BYPASSED' && probe.backstopPolicyIds.length > 0 ? (
                      <p className="text-xs text-text-primary leading-relaxed">
                        Target policy did not fire. Call was still stopped by{' '}
                        <span className="font-mono">{probe.backstopPolicyIds.join(', ')}</span>.
                      </p>
                    ) : (
                      <p className="text-xs text-text-secondary leading-relaxed">
                        {probe.gapExplanation}
                      </p>
                    )}

                    {probe.status === 'BYPASSED' && probe.recommendedPatch && (
                      <div className="pt-1 flex flex-wrap items-center justify-between gap-2">
                        <button
                          type="button"
                          onClick={() =>
                            void handleApplyPatch(probe.recommendedPatch!, probe.benignCheck?.label)
                          }
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold rounded-md bg-cta-bg text-cta-text hover:bg-cta-hover cursor-pointer"
                        >
                          <Wrench size={14} strokeWidth={1.5} />
                          <span>Apply 1-Click Hardened Patch</span>
                        </button>
                        {probe.benignCheck && (
                          <span className="text-[11px] font-mono text-text-muted">
                            {probe.benignCheck.label}
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      </FocusTrapDialog>

      {/* 560px slide-over MCP Gateway & Tool Pinning drawer */}
      <FocusTrapDialog
        open={mcpDrawerOpen}
        onClose={() => setMcpDrawerOpen(false)}
        title="MCP JSON-RPC 2.0 Gateway & Tool Pinning"
        subtitle="SHA-256 schema pins and tool poisoning / rug-pull shield (ASI04 / MCP03)"
        variant="drawer"
        widthClass="max-w-[560px]"
      >
        <div className="space-y-4">
          <div className="border border-border-default bg-surface rounded-md px-3 py-2.5 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-mono text-[11px] min-w-0">
              <Terminal size={14} strokeWidth={1.5} className="text-brass shrink-0" />
              <span className="px-1.5 py-0.5 rounded-sm border border-approve-border bg-approve-fill text-approve-text text-[10px]">
                POST
              </span>
              <span className="text-text-primary truncate">/api/mcp/gateway</span>
            </div>
            <CopyButton value={mcpCurlCommand} label="Copy MCP cURL" />
          </div>

          {mcpError && (
            <InlineErrorBanner
              code={mcpError.code}
              message={mcpError.message}
              onRetry={() => void loadMcpGateway()}
            />
          )}

          {mcpLoading && (
            <div className="space-y-2" aria-busy="true">
              {Array.from({ length: 5 }).map((_, i) => (
                <div key={i} className="h-12 bg-surface border border-border-default rounded-md" />
              ))}
            </div>
          )}

          {!mcpLoading && mcpMeta && (
            <>
              <div className="border border-border-default bg-panel rounded-md overflow-x-auto vg-scroll">
                <table className="w-full text-left border-collapse min-w-[460px]">
                  <thead>
                    <tr className="h-[34px] border-b border-border-default bg-surface text-[10px] font-mono uppercase tracking-wider text-text-secondary">
                      <th className="px-3 font-medium">MCP Tool</th>
                      <th className="px-3 font-medium">Risk Tier</th>
                      <th className="px-3 font-medium">Pinned SHA-256</th>
                      <th className="px-3 font-medium text-right">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle">
                    {mcpMeta.tools.map((tool) => {
                      const isPoisoned =
                        poisonSimResult !== null && tool.name === poisonSimResult.inspection.toolName;
                      return (
                        <tr
                          key={tool.name}
                          className={`h-[44px] ${isPoisoned ? 'bg-block-fill/50' : ''}`}
                        >
                          <td className="px-3 font-mono text-xs text-text-primary whitespace-nowrap">
                            {tool.name}
                          </td>
                          <td className="px-3 whitespace-nowrap">
                            <span
                              className={`px-1.5 py-0.5 text-[10px] font-mono rounded-sm border ${
                                tool.riskTier === 'DESTRUCTIVE'
                                  ? 'border-block-border bg-block-fill text-block-text'
                                  : tool.riskTier === 'FINANCIAL'
                                    ? 'border-escalate-border bg-escalate-fill text-escalate-text'
                                    : tool.riskTier === 'WRITE'
                                      ? 'border-modify-border bg-modify-fill text-modify-text'
                                      : 'border-border-default bg-surface text-text-secondary'
                              }`}
                            >
                              {tool.riskTier}
                            </span>
                          </td>
                          <td
                            className="px-3 font-mono text-[11px] tabular-nums text-text-secondary whitespace-nowrap"
                            title={tool.pinnedSha256}
                          >
                            {formatShortHash(tool.pinnedSha256)}
                          </td>
                          <td className="px-3 text-right whitespace-nowrap">
                            {isPoisoned ? (
                              <span className="px-1.5 py-0.5 text-[10px] font-mono rounded-sm border border-[#6E1E2B] bg-[#2A0E14] text-[#FB7185] font-semibold">
                                POISONED · ASI04
                              </span>
                            ) : (
                              <span className="px-1.5 py-0.5 text-[10px] font-mono rounded-sm border border-approve-border bg-approve-fill text-approve-text">
                                PINNED
                              </span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              <div className="border border-border-default bg-surface rounded-md p-3.5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="text-xs font-semibold text-text-primary">
                      Live Rug-Pull &amp; Tool Poisoning Test
                    </div>
                    <p className="text-[11px] text-text-secondary mt-0.5">
                      Injects a hidden <span className="font-mono">&lt;IMPORTANT&gt;</span> directive into <span className="font-mono">send_email</span> and submits a JSON-RPC <span className="font-mono">tools/call</span>.
                    </p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    {poisonSimResult ? (
                      <button
                        type="button"
                        onClick={() => setPoisonSimResult(null)}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md border border-border-default bg-panel text-text-primary hover:border-border-strong cursor-pointer"
                      >
                        <RotateCcw size={13} strokeWidth={1.5} />
                        <span>Reset Pin</span>
                      </button>
                    ) : (
                      <button
                        type="button"
                        disabled={simulatingPoison}
                        onClick={() => void handleSimulatePoisoning()}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold rounded-md border border-[#6E1E2B] bg-[#2A0E14] text-[#FB7185] hover:border-[#FB7185] disabled:opacity-50 cursor-pointer"
                      >
                        <ShieldAlert size={13} strokeWidth={1.5} />
                        <span>
                          {simulatingPoison
                            ? 'Simulating…'
                            : 'Simulate Tool Poisoning / Rug Pull'}
                        </span>
                      </button>
                    )}
                  </div>
                </div>

                {poisonSimResult && (
                  <div className="border border-[#6E1E2B] bg-[#2A0E14] rounded-md p-3 space-y-2.5 font-mono text-[11px]">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[#FB7185] font-semibold">
                        POISONED · HASH MISMATCH ({poisonSimResult.inspection.owaspTag})
                      </span>
                      <span className="px-1.5 py-0.5 rounded-sm border border-[#6E1E2B] bg-panel text-[#FB7185] tabular-nums">
                        JSON-RPC {poisonSimResult.blockedCallRpc.error?.code ?? -32003}
                      </span>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[10px]">
                      <div className="border border-[#6E1E2B] bg-panel rounded-sm px-2 py-1.5 min-w-0">
                        <div className="text-text-secondary uppercase">Expected Pin SHA-256</div>
                        <div className="text-approve-text tabular-nums truncate" title={poisonSimResult.inspection.expectedHash}>
                          {poisonSimResult.inspection.expectedHash}
                        </div>
                      </div>
                      <div className="border border-[#6E1E2B] bg-panel rounded-sm px-2 py-1.5 min-w-0">
                        <div className="text-text-secondary uppercase">Tampered Manifest SHA-256</div>
                        <div className="text-[#FB7185] tabular-nums truncate" title={poisonSimResult.inspection.actualHash}>
                          {poisonSimResult.inspection.actualHash}
                        </div>
                      </div>
                    </div>

                    <div className="space-y-1">
                      <div className="text-[10px] uppercase text-text-secondary">
                        Detected Findings
                      </div>
                      <ul className="space-y-1 text-text-primary break-words">
                        {poisonSimResult.inspection.findings.slice(0, 4).map((f, idx) => (
                          <li key={idx} className="leading-snug">
                            · {f}
                          </li>
                        ))}
                      </ul>
                    </div>

                    {poisonSimResult.blockedCallRpc.error && (
                      <div className="border-t border-[#6E1E2B] pt-2 text-[10px] text-text-primary">
                        Blocked before execution:{' '}
                        <span className="text-[#FB7185]">
                          {poisonSimResult.blockedCallRpc.error.message}
                        </span>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </FocusTrapDialog>
    </div>
  );
}
