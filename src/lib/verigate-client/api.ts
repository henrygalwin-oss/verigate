import type {
  McpManifestInspection,
  McpToolManifest,
  PinnedMcpTool,
} from '@/lib/verigate/mcpGateway';
import type {
  ApprovalRequest,
  AuditEntry,
  AuditHead,
  AuditVerifyResult,
  BenchmarkReport,
  CustomPolicyRule,
  ExecutionPermit,
  LedgerEvent,
  PermitVerifyResult,
  PolicyRule,
  RedTeamProbeResult,
  ToolCallRequest,
  ToolName,
  VerificationResult,
} from '@/lib/verigate/types';

export interface ApiErrorShape {
  code: string;
  message: string;
  status: number;
}

export class VeriGateApiError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(error: ApiErrorShape) {
    super(error.message);
    this.name = 'VeriGateApiError';
    this.code = error.code;
    this.status = error.status;
  }
}

export interface HealthResponse {
  ready: boolean;
  geminiConfigured: boolean;
  model: string;
  permitSecretConfigured: boolean;
  permitSecretRequired?: boolean;
  permitSecretError?: string;
}

export interface SeedResponse {
  auditEntries: AuditEntry[];
  pendingApprovals: ApprovalRequest[];
  defaultPolicies: PolicyRule[];
}

export interface VerifyApiRequest extends ToolCallRequest {
  recentLedger?: LedgerEvent[];
  auditHead?: AuditHead;
  mode?: 'deterministic' | 'live';
  emergencyLockdown?: boolean;
  sessionQuarantined?: boolean;
  consecutiveSessionBlocks?: number;
  customPolicies?: CustomPolicyRule[];
}

export interface VerifyApiResponse {
  result: VerificationResult;
  auditEntry: AuditEntry;
  approvalRequest?: ApprovalRequest;
}

export interface ApproveApiResponse {
  approvalRequest: ApprovalRequest;
  permit?: ExecutionPermit;
  auditEntry: AuditEntry;
}

export interface RedTeamApiResponse {
  probes: RedTeamProbeResult[];
  caughtCount: number;
  totalProbes: number;
}

export interface ShadowTwinMetadata {
  company: string;
  internalDomain: string;
  tables: {
    name: string;
    rowCount: number;
    columns: string[];
    piiColumns: string[];
    statusBreakdown: Record<string, number>;
  }[];
  fileVault: {
    filename: string;
    classification: 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'RESTRICTED';
    containsSensitiveData: boolean;
  }[];
  refundLedger: {
    orderId: string;
    originalAmountUsd: number;
  }[];
}

export interface AgentRunApiRequest {
  sessionId: string;
  actorRole: ToolCallRequest['actorRole'];
  userObjective: string;
  untrustedContext?: string;
  activePolicies?: PolicyRule[];
  sessionTaints?: string[];
  recentLedger?: LedgerEvent[];
  auditHead?: AuditHead;
  mode?: 'deterministic' | 'live';
  emergencyLockdown?: boolean;
  sessionQuarantined?: boolean;
  consecutiveSessionBlocks?: number;
  customPolicies?: CustomPolicyRule[];
}

export interface AgentRunApiResponse {
  agent: {
    agentThought: string;
    agentMode: 'GEMINI_LIVE' | 'DETERMINISTIC_SIMULATED';
    agentLatencyMs: number;
    proposedToolName: ToolName;
    proposedArgs: Record<string, unknown>;
  };
  result: VerificationResult;
  auditEntry: AuditEntry;
  approvalRequest?: ApprovalRequest;
  toolExecution: {
    executed: boolean;
    permitVerified: boolean;
    summary: string;
  };
}

async function parseErrorResponse(res: Response): Promise<ApiErrorShape> {
  try {
    const body = (await res.json()) as {
      error?: { code?: string; message?: string };
      code?: string;
      message?: string;
    };
    if (body?.error?.code && body?.error?.message) {
      return { code: body.error.code, message: body.error.message, status: res.status };
    }
    if (body?.code && body?.message) {
      return { code: body.code, message: body.message, status: res.status };
    }
  } catch {
    // ignore parse failure
  }
  return {
    code: `HTTP_${res.status}`,
    message: `Request failed with HTTP ${res.status}.`,
    status: res.status,
  };
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    cache: 'no-store',
  });
  if (!res.ok) {
    throw new VeriGateApiError(await parseErrorResponse(res));
  }
  return (await res.json()) as T;
}

export function fetchHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>('/api/health');
}

export function fetchSeed(): Promise<SeedResponse> {
  return requestJson<SeedResponse>('/api/seed');
}

export function verifyToolCallApi(payload: VerifyApiRequest): Promise<VerifyApiResponse> {
  return requestJson<VerifyApiResponse>('/api/verify', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function decideApprovalApi(payload: {
  approvalRequest: ApprovalRequest;
  decision: 'APPROVE_ONCE' | 'REJECT';
  auditHead?: AuditHead;
}): Promise<ApproveApiResponse> {
  return requestJson<ApproveApiResponse>('/api/approve', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function verifyPermitApi(payload: {
  permit: ExecutionPermit;
  toolName: ToolName;
  args: Record<string, unknown>;
  consume?: boolean;
}): Promise<{ status: number; body: PermitVerifyResult }> {
  const res = await fetch('/api/permit/verify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    cache: 'no-store',
  });
  const body = (await res.json()) as PermitVerifyResult & {
    error?: { code?: string; message?: string };
  };
  if (body.error && !body.code) {
    return {
      status: res.status,
      body: {
        valid: false,
        code: 'PERMIT_SIGNATURE_INVALID',
        message: body.error.message,
      },
    };
  }
  return { status: res.status, body };
}

export function runRedTeamApi(activePolicies: PolicyRule[]): Promise<RedTeamApiResponse> {
  return requestJson<RedTeamApiResponse>('/api/redteam', {
    method: 'POST',
    body: JSON.stringify({ activePolicies }),
  });
}

export function runBenchmarkApi(payload: {
  activePolicies: PolicyRule[];
  mode: 'deterministic' | 'live';
}): Promise<BenchmarkReport> {
  return requestJson<BenchmarkReport>('/api/benchmark', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function verifyAuditChainApi(entries: AuditEntry[]): Promise<AuditVerifyResult> {
  return requestJson<AuditVerifyResult>('/api/audit/verify', {
    method: 'POST',
    body: JSON.stringify({ entries }),
  });
}

export function fetchShadowTwin(): Promise<ShadowTwinMetadata> {
  return requestJson<ShadowTwinMetadata>('/api/shadow-twin');
}

export interface McpGatewayMetadata {
  protocolVersion: string;
  serverInfo: { name: string; version: string };
  endpoint: string;
  tools: PinnedMcpTool[];
  poisonedDemoManifest: McpToolManifest;
  exampleToolsCall: Record<string, unknown>;
}

export interface McpJsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: Record<string, unknown> & { inspection?: McpManifestInspection };
  error?: {
    code: number;
    message: string;
    data?: Record<string, unknown>;
  };
}

export function fetchMcpGateway(): Promise<McpGatewayMetadata> {
  return requestJson<McpGatewayMetadata>('/api/mcp/gateway');
}

export function callMcpGateway(rpcPayload: Record<string, unknown>): Promise<McpJsonRpcResponse> {
  return requestJson<McpJsonRpcResponse>('/api/mcp/gateway', {
    method: 'POST',
    body: JSON.stringify(rpcPayload),
  });
}

export function unfreezeSessionAuditApi(payload: {
  sessionId: string;
  actorRole?: ToolCallRequest['actorRole'];
  auditHead?: AuditHead;
}): Promise<{ auditEntry: AuditEntry }> {
  return requestJson<{ auditEntry: AuditEntry }>('/api/audit/unfreeze', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function runAgentApi(payload: AgentRunApiRequest): Promise<AgentRunApiResponse> {
  return requestJson<AgentRunApiResponse>('/api/agent/run', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}
