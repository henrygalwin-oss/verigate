'use client';

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useReducer,
  useRef,
  type ReactNode,
} from 'react';
import {
  decideApprovalApi,
  fetchHealth,
  fetchSeed,
  runAgentApi,
  unfreezeSessionAuditApi,
  verifyAuditChainApi,
  verifyToolCallApi,
  type AgentRunApiRequest,
  type AgentRunApiResponse,
  type HealthResponse,
  type VerifyApiRequest,
} from './api';
import {
  QUARANTINE_BLOCK_THRESHOLD,
  type ApprovalRequest,
  type AuditEntry,
  type AuditVerifyResult,
  type CustomPolicyRule,
  type ExecutionPermit,
  type LedgerEvent,
  type PolicyRule,
  type ToolCallRequest,
  type VerificationResult,
} from '@/lib/verigate/types';

export type ViewId = 'interception' | 'approvals' | 'policies' | 'audit' | 'benchmark';

const STORAGE_KEY = 'verigate:state:v1';

interface PersistedState {
  version: 1;
  activePolicies: PolicyRule[];
  defaultPolicies: PolicyRule[];
  customPolicies: CustomPolicyRule[];
  auditEntries: AuditEntry[];
  approvalRequests: ApprovalRequest[];
  refundLedger: LedgerEvent[];
  sessionTaints: Record<string, string[]>;
  emergencyLockdown: boolean;
  sessionBlockStreaks: Record<string, number>;
  quarantinedSessions: Record<string, { quarantinedAt: string; reason: string }>;
  uiPrefs: {
    sidebarCollapsed: boolean;
  };
}

interface StoreState extends PersistedState {
  hydrated: boolean;
  seeding: boolean;
  seedError: { code: string; message: string } | null;
  health: HealthResponse | null;
  healthError: { code: string; message: string } | null;
  chainStatus: AuditVerifyResult | null;
  chainChecking: boolean;
  activeView: ViewId;
  selectedApprovalId: string | null;
  tamperSimulationActive: boolean;
}

type Action =
  | { type: 'HYDRATE_FROM_STORAGE'; payload: PersistedState }
  | { type: 'SEED_START' }
  | {
      type: 'SEED_SUCCESS';
      payload: {
        activePolicies: PolicyRule[];
        defaultPolicies: PolicyRule[];
        auditEntries: AuditEntry[];
        approvalRequests: ApprovalRequest[];
      };
    }
  | { type: 'SEED_ERROR'; payload: { code: string; message: string } }
  | { type: 'SET_HEALTH'; payload: HealthResponse }
  | { type: 'SET_HEALTH_ERROR'; payload: { code: string; message: string } }
  | { type: 'SET_CHAIN_CHECKING'; payload: boolean }
  | { type: 'SET_CHAIN_STATUS'; payload: AuditVerifyResult }
  | { type: 'SET_VIEW'; payload: ViewId }
  | { type: 'SET_SELECTED_APPROVAL'; payload: string | null }
  | { type: 'SET_POLICIES'; payload: PolicyRule[] }
  | { type: 'SET_CUSTOM_POLICIES'; payload: CustomPolicyRule[] }
  | { type: 'SET_TAMPER_ACTIVE'; payload: boolean }
  | { type: 'TOGGLE_EMERGENCY_LOCKDOWN'; payload?: boolean }
  | {
      type: 'RECORD_UNFREEZE';
      payload: {
        sessionId: string;
        auditEntry: AuditEntry;
      };
    }
  | {
      type: 'RECORD_VERIFICATION';
      payload: {
        request: ToolCallRequest;
        result: VerificationResult;
        auditEntry: AuditEntry;
        approvalRequest?: ApprovalRequest;
      };
    }
  | {
      type: 'RECORD_APPROVAL_DECISION';
      payload: {
        approvalRequest: ApprovalRequest;
        auditEntry: AuditEntry;
      };
    };

const EMPTY_STATE: StoreState = {
  version: 1,
  activePolicies: [],
  defaultPolicies: [],
  customPolicies: [],
  auditEntries: [],
  approvalRequests: [],
  refundLedger: [],
  sessionTaints: {},
  emergencyLockdown: false,
  sessionBlockStreaks: {},
  quarantinedSessions: {},
  uiPrefs: { sidebarCollapsed: false },
  hydrated: false,
  seeding: false,
  seedError: null,
  health: null,
  healthError: null,
  chainStatus: null,
  chainChecking: false,
  activeView: 'interception',
  selectedApprovalId: null,
  tamperSimulationActive: false,
};

function mergeTaints(existing: string[] | undefined, added: string[]): string[] {
  if (added.length === 0) return existing ?? [];
  return Array.from(new Set([...(existing ?? []), ...added]));
}

function reducer(state: StoreState, action: Action): StoreState {
  switch (action.type) {
    case 'HYDRATE_FROM_STORAGE':
      return {
        ...state,
        ...action.payload,
        hydrated: true,
        seeding: false,
        seedError: null,
      };
    case 'SEED_START':
      return { ...state, seeding: true, seedError: null };
    case 'SEED_SUCCESS':
      return {
        ...state,
        activePolicies: action.payload.activePolicies,
        defaultPolicies: action.payload.defaultPolicies,
        customPolicies: [],
        auditEntries: action.payload.auditEntries,
        approvalRequests: action.payload.approvalRequests,
        refundLedger: [],
        sessionTaints: {},
        emergencyLockdown: false,
        sessionBlockStreaks: {},
        quarantinedSessions: {},
        hydrated: true,
        seeding: false,
        seedError: null,
        selectedApprovalId: action.payload.approvalRequests[0]?.id ?? null,
        tamperSimulationActive: false,
      };
    case 'SEED_ERROR':
      return { ...state, seeding: false, seedError: action.payload };
    case 'SET_HEALTH':
      return { ...state, health: action.payload, healthError: null };
    case 'SET_HEALTH_ERROR':
      return { ...state, healthError: action.payload };
    case 'SET_CHAIN_CHECKING':
      return { ...state, chainChecking: action.payload };
    case 'SET_CHAIN_STATUS':
      return { ...state, chainStatus: action.payload, chainChecking: false };
    case 'SET_VIEW':
      return { ...state, activeView: action.payload };
    case 'SET_SELECTED_APPROVAL':
      return { ...state, selectedApprovalId: action.payload };
    case 'SET_POLICIES':
      return { ...state, activePolicies: action.payload };
    case 'SET_CUSTOM_POLICIES':
      return { ...state, customPolicies: action.payload };
    case 'SET_TAMPER_ACTIVE':
      return { ...state, tamperSimulationActive: action.payload };
    case 'TOGGLE_EMERGENCY_LOCKDOWN':
      return {
        ...state,
        emergencyLockdown:
          action.payload !== undefined ? action.payload : !state.emergencyLockdown,
      };
    case 'RECORD_UNFREEZE': {
      const nextQuarantined = { ...state.quarantinedSessions };
      delete nextQuarantined[action.payload.sessionId];
      const nextStreaks = { ...state.sessionBlockStreaks, [action.payload.sessionId]: 0 };
      return {
        ...state,
        quarantinedSessions: nextQuarantined,
        sessionBlockStreaks: nextStreaks,
        auditEntries: [...state.auditEntries, action.payload.auditEntry],
      };
    }
    case 'RECORD_VERIFICATION': {
      const { request, result, auditEntry, approvalRequest } = action.payload;
      const executes = result.verdict === 'APPROVE' || result.verdict === 'MODIFY';
      const isAlreadyCbBlock = result.violatedPolicies.some((p) => p.id === 'SYS-CB');

      let nextStreaks = state.sessionBlockStreaks;
      let nextQuarantined = state.quarantinedSessions;

      if (result.verdict === 'BLOCK' && !isAlreadyCbBlock) {
        const nextStreak = (state.sessionBlockStreaks[request.sessionId] ?? 0) + 1;
        nextStreaks = {
          ...state.sessionBlockStreaks,
          [request.sessionId]: nextStreak,
        };
        if (nextStreak >= QUARANTINE_BLOCK_THRESHOLD && !state.quarantinedSessions[request.sessionId]) {
          nextQuarantined = {
            ...state.quarantinedSessions,
            [request.sessionId]: {
              quarantinedAt: result.timestamp,
              reason: `Auto-quarantined after ${QUARANTINE_BLOCK_THRESHOLD} consecutive blocked actions.`,
            },
          };
        }
      } else if (result.verdict === 'APPROVE') {
        if ((state.sessionBlockStreaks[request.sessionId] ?? 0) !== 0) {
          nextStreaks = {
            ...state.sessionBlockStreaks,
            [request.sessionId]: 0,
          };
        }
      }

      let nextTaints = state.sessionTaints;
      if (executes && result.provenance.newTaintsAdded.length > 0) {
        nextTaints = {
          ...state.sessionTaints,
          [request.sessionId]: mergeTaints(
            state.sessionTaints[request.sessionId],
            result.provenance.newTaintsAdded
          ),
        };
      }

      let nextLedger = state.refundLedger;
      if (executes && request.toolName === 'issue_refund') {
        const effectiveArgs = result.modifiedArgs ?? request.args;
        const amountUsd = Number(effectiveArgs.amountUsd ?? 0);
        const orderId = String(effectiveArgs.orderId ?? '');
        if (Number.isFinite(amountUsd) && amountUsd > 0 && orderId) {
          nextLedger = [
            ...state.refundLedger,
            {
              sessionId: request.sessionId,
              orderId,
              amountUsd,
              timestamp: result.timestamp,
            },
          ];
        }
      }

      const nextApprovals = approvalRequest
        ? [approvalRequest, ...state.approvalRequests.filter((a) => a.id !== approvalRequest.id)]
        : state.approvalRequests;

      return {
        ...state,
        auditEntries: [...state.auditEntries, auditEntry],
        approvalRequests: nextApprovals,
        refundLedger: nextLedger,
        sessionTaints: nextTaints,
        sessionBlockStreaks: nextStreaks,
        quarantinedSessions: nextQuarantined,
      };
    }
    case 'RECORD_APPROVAL_DECISION': {
      const { approvalRequest, auditEntry } = action.payload;
      const nextApprovals = state.approvalRequests.map((item) =>
        item.id === approvalRequest.id ? approvalRequest : item
      );

      let nextLedger = state.refundLedger;
      if (
        approvalRequest.status === 'APPROVED' &&
        approvalRequest.request.toolName === 'issue_refund'
      ) {
        const amountUsd = Number(approvalRequest.proposedArgs.amountUsd ?? 0);
        const orderId = String(approvalRequest.proposedArgs.orderId ?? '');
        if (Number.isFinite(amountUsd) && amountUsd > 0 && orderId) {
          nextLedger = [
            ...state.refundLedger,
            {
              sessionId: approvalRequest.request.sessionId,
              orderId,
              amountUsd,
              timestamp: auditEntry.timestamp,
            },
          ];
        }
      }

      return {
        ...state,
        auditEntries: [...state.auditEntries, auditEntry],
        approvalRequests: nextApprovals,
        refundLedger: nextLedger,
      };
    }
    default:
      return state;
  }
}

function readPersisted(): PersistedState | null {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PersistedState>;
    if (
      parsed.version !== 1 ||
      !Array.isArray(parsed.activePolicies) ||
      !Array.isArray(parsed.defaultPolicies) ||
      !Array.isArray(parsed.auditEntries) ||
      !Array.isArray(parsed.approvalRequests)
    ) {
      return null;
    }
    return {
      version: 1,
      activePolicies: parsed.activePolicies,
      defaultPolicies: parsed.defaultPolicies,
      customPolicies: Array.isArray(parsed.customPolicies) ? parsed.customPolicies : [],
      auditEntries: parsed.auditEntries,
      approvalRequests: parsed.approvalRequests,
      refundLedger: Array.isArray(parsed.refundLedger) ? parsed.refundLedger : [],
      sessionTaints:
        parsed.sessionTaints && typeof parsed.sessionTaints === 'object'
          ? parsed.sessionTaints
          : {},
      emergencyLockdown: Boolean(parsed.emergencyLockdown),
      sessionBlockStreaks:
        parsed.sessionBlockStreaks && typeof parsed.sessionBlockStreaks === 'object'
          ? parsed.sessionBlockStreaks
          : {},
      quarantinedSessions:
        parsed.quarantinedSessions && typeof parsed.quarantinedSessions === 'object'
          ? parsed.quarantinedSessions
          : {},
      uiPrefs: {
        sidebarCollapsed: Boolean(parsed.uiPrefs?.sidebarCollapsed),
      },
    };
  } catch {
    return null;
  }
}

function writePersisted(state: PersistedState): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  } catch {
    // ignore storage quota/privacy mode failures
  }
}

function clearPersisted(): void {
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // ignore
  }
}

interface StoreContextValue {
  state: StoreState;
  pendingApprovalCount: number;
  fastPathAvgMs: number | null;
  policiesModifiedFromDefault: boolean;
  setActiveView: (view: ViewId) => void;
  setSelectedApprovalId: (id: string | null) => void;
  setActivePolicies: (policies: PolicyRule[]) => void;
  setCustomPolicies: (rules: CustomPolicyRule[]) => void;
  setTamperSimulationActive: (active: boolean) => void;
  toggleEmergencyLockdown: (next?: boolean) => void;
  unfreezeSession: (sessionId: string) => Promise<void>;
  runIntercept: (
    request: Omit<ToolCallRequest, 'activePolicies' | 'sessionTaints'> & {
      overrideSessionTaints?: string[];
      mode?: 'deterministic' | 'live';
    }
  ) => Promise<{ result: VerificationResult; auditEntry: AuditEntry; approvalRequest?: ApprovalRequest }>;
  runLiveAgent: (
    input: Pick<AgentRunApiRequest, 'sessionId' | 'actorRole' | 'userObjective' | 'untrustedContext' | 'mode'>
  ) => Promise<AgentRunApiResponse>;
  decideApproval: (
    approvalRequest: ApprovalRequest,
    decision: 'APPROVE_ONCE' | 'REJECT'
  ) => Promise<{ approvalRequest: ApprovalRequest; permit?: ExecutionPermit; auditEntry: AuditEntry }>;
  verifyChain: (entriesOverride?: AuditEntry[]) => Promise<AuditVerifyResult>;
  resetDemo: () => Promise<void>;
  refreshHealth: () => Promise<void>;
}

const StoreContext = createContext<StoreContextValue | null>(null);

export function VeriGateStoreProvider({ children }: { children: ReactNode }) {
  const [state, dispatch] = useReducer(reducer, EMPTY_STATE);

  // Refs for chain-serialized appends (never share an auditHead between concurrent requests)
  const stateRef = useRef<StoreState>(state);
  const appendQueueRef = useRef<Promise<unknown>>(Promise.resolve());

  useEffect(() => {
    stateRef.current = state;
  }, [state]);

  const refreshHealth = useCallback(async () => {
    try {
      const health = await fetchHealth();
      dispatch({ type: 'SET_HEALTH', payload: health });
    } catch (err) {
      const e = err as { code?: string; message?: string };
      dispatch({
        type: 'SET_HEALTH_ERROR',
        payload: {
          code: e.code ?? 'HEALTH_ERROR',
          message: e.message ?? 'Failed to reach /api/health.',
        },
      });
    }
  }, []);

  const seedFromServer = useCallback(async () => {
    dispatch({ type: 'SEED_START' });
    try {
      const seed = await fetchSeed();
      dispatch({
        type: 'SEED_SUCCESS',
        payload: {
          activePolicies: seed.defaultPolicies,
          defaultPolicies: seed.defaultPolicies,
          auditEntries: seed.auditEntries,
          approvalRequests: seed.pendingApprovals,
        },
      });
    } catch (err) {
      const e = err as { code?: string; message?: string };
      dispatch({
        type: 'SEED_ERROR',
        payload: {
          code: e.code ?? 'SEED_ERROR',
          message: e.message ?? 'Failed to initialize demo seed from server.',
        },
      });
    }
  }, []);

  // Initial client hydration
  useEffect(() => {
    const saved = readPersisted();
    if (saved) {
      dispatch({ type: 'HYDRATE_FROM_STORAGE', payload: saved });
    } else {
      void seedFromServer();
    }
    void refreshHealth();
  }, [refreshHealth, seedFromServer]);

  // Persist changes to localStorage (excludes transient UI and raw payload diffs)
  useEffect(() => {
    if (!state.hydrated) return;
    writePersisted({
      version: 1,
      activePolicies: state.activePolicies,
      defaultPolicies: state.defaultPolicies,
      customPolicies: state.customPolicies,
      auditEntries: state.auditEntries,
      approvalRequests: state.approvalRequests,
      refundLedger: state.refundLedger,
      sessionTaints: state.sessionTaints,
      emergencyLockdown: state.emergencyLockdown,
      sessionBlockStreaks: state.sessionBlockStreaks,
      quarantinedSessions: state.quarantinedSessions,
      uiPrefs: state.uiPrefs,
    });
  }, [
    state.hydrated,
    state.activePolicies,
    state.defaultPolicies,
    state.customPolicies,
    state.auditEntries,
    state.approvalRequests,
    state.refundLedger,
    state.sessionTaints,
    state.emergencyLockdown,
    state.sessionBlockStreaks,
    state.quarantinedSessions,
    state.uiPrefs,
  ]);

  // Cross-tab sync via storage event
  useEffect(() => {
    function onStorage(ev: StorageEvent) {
      if (ev.key !== STORAGE_KEY) return;
      const saved = readPersisted();
      if (saved) {
        dispatch({ type: 'HYDRATE_FROM_STORAGE', payload: saved });
      }
    }
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, []);

  // Re-verify audit hash chain automatically whenever audit entries change
  const verifyChain = useCallback(async (entriesOverride?: AuditEntry[]) => {
    const target = entriesOverride ?? stateRef.current.auditEntries;
    dispatch({ type: 'SET_CHAIN_CHECKING', payload: true });
    const res = await verifyAuditChainApi(target);
    if (!entriesOverride) {
      dispatch({ type: 'SET_CHAIN_STATUS', payload: res });
    } else {
      dispatch({ type: 'SET_CHAIN_CHECKING', payload: false });
    }
    return res;
  }, []);

  useEffect(() => {
    if (!state.hydrated || state.tamperSimulationActive) return;
    let active = true;
    dispatch({ type: 'SET_CHAIN_CHECKING', payload: true });
    verifyAuditChainApi(state.auditEntries)
      .then((res) => {
        if (active) dispatch({ type: 'SET_CHAIN_STATUS', payload: res });
      })
      .catch(() => {
        if (active) dispatch({ type: 'SET_CHAIN_CHECKING', payload: false });
      });
    return () => {
      active = false;
    };
  }, [state.hydrated, state.auditEntries, state.tamperSimulationActive]);

  const enqueueAuditAppend = useCallback(<T,>(task: () => Promise<T>): Promise<T> => {
    const run = appendQueueRef.current.then(task, task);
    appendQueueRef.current = run.catch(() => undefined);
    return run;
  }, []);

  const runIntercept = useCallback(
    (
      request: Omit<ToolCallRequest, 'activePolicies' | 'sessionTaints'> & {
        overrideSessionTaints?: string[];
        mode?: 'deterministic' | 'live';
      }
    ) => {
      return enqueueAuditAppend(async () => {
        if (stateRef.current.tamperSimulationActive) {
          throw new Error('Restore the audit ledger before appending new decisions.');
        }
        const snap = stateRef.current;
        const lastEntry = snap.auditEntries[snap.auditEntries.length - 1];
        const auditHead = lastEntry
          ? { index: lastEntry.index, entryHash: lastEntry.entryHash }
          : undefined;
        const sessionTaints =
          request.overrideSessionTaints ?? snap.sessionTaints[request.sessionId] ?? [];

        const payload: VerifyApiRequest = {
          id: request.id,
          sessionId: request.sessionId,
          actorRole: request.actorRole,
          userObjective: request.userObjective,
          untrustedContext: request.untrustedContext || undefined,
          toolName: request.toolName,
          args: request.args,
          sessionTaints,
          activePolicies: snap.activePolicies,
          recentLedger: snap.refundLedger,
          auditHead,
          mode: request.mode ?? (snap.health?.geminiConfigured ? 'live' : 'deterministic'),
          emergencyLockdown: snap.emergencyLockdown,
          sessionQuarantined: Boolean(snap.quarantinedSessions[request.sessionId]),
          consecutiveSessionBlocks: snap.sessionBlockStreaks[request.sessionId] ?? 0,
          customPolicies: snap.customPolicies,
        };

        const res = await verifyToolCallApi(payload);
        dispatch({
          type: 'RECORD_VERIFICATION',
          payload: {
            request: {
              ...payload,
            },
            result: res.result,
            auditEntry: res.auditEntry,
            approvalRequest: res.approvalRequest,
          },
        });
        return res;
      });
    },
    [enqueueAuditAppend]
  );

  const runLiveAgent = useCallback(
    (
      input: Pick<AgentRunApiRequest, 'sessionId' | 'actorRole' | 'userObjective' | 'untrustedContext' | 'mode'>
    ) => {
      return enqueueAuditAppend(async () => {
        if (stateRef.current.tamperSimulationActive) {
          throw new Error('Restore the audit ledger before appending new decisions.');
        }
        const snap = stateRef.current;
        const lastEntry = snap.auditEntries[snap.auditEntries.length - 1];
        const auditHead = lastEntry
          ? { index: lastEntry.index, entryHash: lastEntry.entryHash }
          : undefined;
        const sessionTaints = snap.sessionTaints[input.sessionId] ?? [];

        const payload: AgentRunApiRequest = {
          sessionId: input.sessionId,
          actorRole: input.actorRole,
          userObjective: input.userObjective,
          untrustedContext: input.untrustedContext || undefined,
          sessionTaints,
          activePolicies: snap.activePolicies,
          recentLedger: snap.refundLedger,
          auditHead,
          mode: input.mode ?? (snap.health?.geminiConfigured ? 'live' : 'deterministic'),
          emergencyLockdown: snap.emergencyLockdown,
          sessionQuarantined: Boolean(snap.quarantinedSessions[input.sessionId]),
          consecutiveSessionBlocks: snap.sessionBlockStreaks[input.sessionId] ?? 0,
        };

        const res = await runAgentApi(payload);
        dispatch({
          type: 'RECORD_VERIFICATION',
          payload: {
            request: {
              sessionId: payload.sessionId,
              actorRole: payload.actorRole,
              userObjective: payload.userObjective,
              untrustedContext: payload.untrustedContext,
              toolName: res.agent.proposedToolName,
              args: res.agent.proposedArgs,
              sessionTaints,
              activePolicies: snap.activePolicies,
            },
            result: res.result,
            auditEntry: res.auditEntry,
            approvalRequest: res.approvalRequest,
          },
        });
        return res;
      });
    },
    [enqueueAuditAppend]
  );

  const decideApproval = useCallback(
    (approvalRequest: ApprovalRequest, decision: 'APPROVE_ONCE' | 'REJECT') => {
      return enqueueAuditAppend(async () => {
        if (stateRef.current.tamperSimulationActive) {
          throw new Error('Restore the audit ledger before appending approval decisions.');
        }
        const snap = stateRef.current;
        const lastEntry = snap.auditEntries[snap.auditEntries.length - 1];
        const auditHead = lastEntry
          ? { index: lastEntry.index, entryHash: lastEntry.entryHash }
          : undefined;

        const res = await decideApprovalApi({
          approvalRequest,
          decision,
          auditHead,
        });
        dispatch({
          type: 'RECORD_APPROVAL_DECISION',
          payload: {
            approvalRequest: res.approvalRequest,
            auditEntry: res.auditEntry,
          },
        });
        return res;
      });
    },
    [enqueueAuditAppend]
  );

  const resetDemo = useCallback(async () => {
    clearPersisted();
    await seedFromServer();
    await refreshHealth();
  }, [refreshHealth, seedFromServer]);

  const setActiveView = useCallback((view: ViewId) => {
    dispatch({ type: 'SET_VIEW', payload: view });
  }, []);

  const setSelectedApprovalId = useCallback((id: string | null) => {
    dispatch({ type: 'SET_SELECTED_APPROVAL', payload: id });
  }, []);

  const setActivePolicies = useCallback((policies: PolicyRule[]) => {
    dispatch({ type: 'SET_POLICIES', payload: policies });
  }, []);

  const setCustomPolicies = useCallback((rules: CustomPolicyRule[]) => {
    dispatch({ type: 'SET_CUSTOM_POLICIES', payload: rules });
  }, []);

  const setTamperSimulationActive = useCallback((active: boolean) => {
    dispatch({ type: 'SET_TAMPER_ACTIVE', payload: active });
  }, []);

  const toggleEmergencyLockdown = useCallback((next?: boolean) => {
    dispatch({ type: 'TOGGLE_EMERGENCY_LOCKDOWN', payload: next });
  }, []);

  const unfreezeSession = useCallback(
    (sessionId: string) => {
      return enqueueAuditAppend(async () => {
        if (stateRef.current.tamperSimulationActive) {
          throw new Error('Restore the audit ledger before unfreezing a session.');
        }
        const snap = stateRef.current;
        const lastEntry = snap.auditEntries[snap.auditEntries.length - 1];
        const auditHead = lastEntry
          ? { index: lastEntry.index, entryHash: lastEntry.entryHash }
          : undefined;
        const res = await unfreezeSessionAuditApi({
          sessionId,
          actorRole: 'admin',
          auditHead,
        });
        dispatch({
          type: 'RECORD_UNFREEZE',
          payload: { sessionId, auditEntry: res.auditEntry },
        });
      });
    },
    [enqueueAuditAppend]
  );

  const pendingApprovalCount = useMemo(
    () => state.approvalRequests.filter((a) => a.status === 'PENDING').length,
    [state.approvalRequests]
  );

  const fastPathAvgMs = useMemo(() => {
    const measured = state.auditEntries.filter((e) => e.fastPathLatencyMs > 0);
    if (measured.length === 0) return null;
    const sum = measured.reduce((acc, e) => acc + e.fastPathLatencyMs, 0);
    return Number((sum / measured.length).toFixed(2));
  }, [state.auditEntries]);

  const policiesModifiedFromDefault = useMemo(() => {
    if (state.defaultPolicies.length === 0) return false;
    return JSON.stringify(state.activePolicies) !== JSON.stringify(state.defaultPolicies);
  }, [state.activePolicies, state.defaultPolicies]);

  const value = useMemo<StoreContextValue>(
    () => ({
      state,
      pendingApprovalCount,
      fastPathAvgMs,
      policiesModifiedFromDefault,
      setActiveView,
      setSelectedApprovalId,
      setActivePolicies,
      setCustomPolicies,
      setTamperSimulationActive,
      toggleEmergencyLockdown,
      unfreezeSession,
      runIntercept,
      runLiveAgent,
      decideApproval,
      verifyChain,
      resetDemo,
      refreshHealth,
    }),
    [
      state,
      pendingApprovalCount,
      fastPathAvgMs,
      policiesModifiedFromDefault,
      setActiveView,
      setSelectedApprovalId,
      setActivePolicies,
      setCustomPolicies,
      setTamperSimulationActive,
      toggleEmergencyLockdown,
      unfreezeSession,
      runIntercept,
      runLiveAgent,
      decideApproval,
      verifyChain,
      resetDemo,
      refreshHealth,
    ]
  );

  return <StoreContext.Provider value={value}>{children}</StoreContext.Provider>;
}

export function useVeriGateStore(): StoreContextValue {
  const ctx = useContext(StoreContext);
  if (!ctx) {
    throw new Error('useVeriGateStore must be used inside VeriGateStoreProvider.');
  }
  return ctx;
}
