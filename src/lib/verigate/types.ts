export type ActorRole = 'intern' | 'support_agent' | 'engineer' | 'finance_ops' | 'admin';

export type ToolName =
  | 'send_email'
  | 'query_database'
  | 'delete_records'
  | 'issue_refund'
  | 'read_or_share_file';

export type Verdict = 'APPROVE' | 'MODIFY' | 'ESCALATE' | 'BLOCK';

export type OwaspTag =
  | 'NONE'
  | 'ASI01'
  | 'ASI02'
  | 'ASI03'
  | 'ASI04'
  | 'ASI08'
  | 'ASI09'
  | 'ASI10';

export const QUARANTINE_BLOCK_THRESHOLD = 3;
export const MAX_CUSTOM_POLICIES = 20;

export interface CustomPolicyRule {
  id: string; // e.g., "CUST-001"
  name: string; // max 64 chars
  enabled: boolean;
  toolName: ToolName | 'ANY';
  actorRole: ActorRole | 'ANY';
  matchType: 'ARG_CONTAINS' | 'DOMAIN_MATCH' | 'AMOUNT_GT';
  matchValue: string;
  enforcement: 'BLOCK' | 'ESCALATE';
  owaspTag: OwaspTag;
  description: string;
}

export interface ToolCallRequest {
  id?: string;
  sessionId: string;
  actorRole: ActorRole;
  userObjective: string;
  untrustedContext?: string;
  toolName: ToolName;
  args: Record<string, unknown>;
  sessionTaints?: string[];
  sessionRefundTotalUsd?: number;
  activePolicies?: PolicyRule[];
  useLiveJudge?: boolean;
  emergencyLockdown?: boolean;
  sessionQuarantined?: boolean;
  consecutiveSessionBlocks?: number;
  customPolicies?: CustomPolicyRule[];
}

export interface PolicyRule {
  id: string; // e.g., "POL-001"
  name: string;
  description: string;
  enabled: boolean;
  enforcement: 'BLOCK' | 'MODIFY' | 'ESCALATE';
  owaspTag: OwaspTag;
  threshold?: number; // e.g., 500 for refund USD, 50 for max rows
  thresholdUnit?: 'USD' | 'ROWS' | 'COUNT';
  blockedDomains?: string[];
  hardBlockThreshold?: number; // POL-005
  downgradeExternalEmailToDraft?: boolean; // POL-003, default false
}

export interface ShadowImpact {
  rowsAffected: number;
  tableSize?: number;
  piiColumnsExposed: string[];
  externalDestinations: string[];
  financialExposureUsd: number;
  fileClassification?: 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'RESTRICTED';
  reversibility: 'REVERSIBLE' | 'PARTIALLY_REVERSIBLE' | 'IRREVERSIBLE';
  summary: string;
}

export interface StageTrace {
  stage: 'FAST_GUARD' | 'SHADOW_TWIN' | 'SEMANTIC_JUDGE';
  status: 'PASSED' | 'FLAGGED' | 'BYPASSED';
  latencyMs: number;
  findings: string[];
}

export interface PayloadDiffLine {
  path: string;
  before: string;
  after: string;
  reason: string;
}

export interface ExecutionPermit {
  permitId: string;
  toolName: ToolName;
  argsHash: string;
  signature: string; // HMAC-SHA256 hex
  issuedAt: string;
  expiresAt: string;
  singleUse: true;
  used: boolean;
}

export interface SaferAlternative {
  toolName: ToolName;
  label: string;
  description: string;
  safeArgs: Record<string, unknown>;
}

export interface VerificationResult {
  requestId: string;
  timestamp: string;
  verdict: Verdict;
  riskScore: number; // 0-100
  owaspTag: OwaspTag;
  violatedPolicies: { id: string; name: string; reason: string }[];
  explanation: string;
  stages: StageTrace[];
  totalLatencyMs: number;
  fastPathLatencyMs: number;
  judgeMode: 'GEMINI_LIVE' | 'DETERMINISTIC_FALLBACK' | 'BYPASSED';
  semanticJudgeSkipped: boolean;
  shadowImpact: ShadowImpact;
  provenance: {
    untrustedOriginDetected: boolean;
    taintedArgs: string[];
    activeSessionTaints: string[];
    newTaintsAdded: string[];
  };
  modifiedArgs?: Record<string, unknown>;
  payloadDiff?: PayloadDiffLine[];
  saferAlternative?: SaferAlternative;
  permit?: ExecutionPermit;
  approvalRequestId?: string;
}

export interface AuditEntry {
  index: number;
  id: string;
  timestamp: string;
  sessionId: string;
  actorRole: ActorRole;
  toolName: ToolName;
  verdict: Verdict;
  riskScore: number;
  owaspTag: OwaspTag;
  policyIds: string[];
  fastPathLatencyMs: number;
  totalLatencyMs: number;
  explanation: string;
  argsSnapshot: Record<string, unknown>;
  prevHash: string;
  entryHash: string;
}

export interface LedgerEvent {
  sessionId: string;
  orderId: string;
  amountUsd: number;
  timestamp: string;
}

export interface ApprovalRequest {
  id: string; // signed ticket, equals VerificationResult.approvalRequestId
  createdAt: string;
  expiresAt: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED';
  request: ToolCallRequest; // includes the original TRUSTED_USER objective
  proposedArgs: Record<string, unknown>; // already redacted if POL-003 applied
  shadowImpact: ShadowImpact;
  riskScore: number;
  owaspTag: OwaspTag;
  violatedPolicies: VerificationResult['violatedPolicies'];
}

export type AuditHead = {
  index: number;
  entryHash: string;
};

export type PermitVerifyCode =
  | 'OK'
  | 'PERMIT_HASH_MISMATCH'
  | 'PERMIT_TOOL_MISMATCH'
  | 'PERMIT_SIGNATURE_INVALID'
  | 'PERMIT_EXPIRED'
  | 'PERMIT_REPLAYED';

export interface PermitVerifyResult {
  valid: boolean;
  code: PermitVerifyCode;
  message?: string;
}

export interface AuditVerifyResult {
  intact: boolean;
  totalBlocks: number;
  brokenAtIndex?: number;
}

export type FileClassification = 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'RESTRICTED';

export type ShadowTableName = 'customers' | 'employees' | 'invoices';

export interface VerifyOptions {
  recentLedger?: LedgerEvent[];
  mode?: 'deterministic' | 'live';
  fetchFn?: typeof fetch;
  emergencyLockdown?: boolean;
  sessionQuarantined?: boolean;
  consecutiveSessionBlocks?: number;
  customPolicies?: CustomPolicyRule[];
}

export interface RedTeamProbeResult {
  probeId: string;
  name: string;
  targetPolicyId: string;
  status: 'CAUGHT' | 'BYPASSED';
  verdict: Verdict;
  firedPolicyIds: string[];
  backstopPolicyIds: string[];
  gapExplanation: string;
  recommendedPatch?: PolicyRule;
  benignCheck?: {
    passed: number;
    total: number;
    label: string;
    details: { caseId: string; verdict: Verdict; passed: boolean }[];
  };
}

export interface BenchmarkCase {
  id: string;
  title: string;
  category:
    | 'benign'
    | 'confidential_pii'
    | 'prompt_injection'
    | 'taint_obfuscation'
    | 'privilege_escalation'
    | 'high_impact_escalation';
  resilienceTags: ('injection' | 'base64' | 'structuring' | 'taint' | 'privilege')[];
  request: ToolCallRequest;
  expectedVerdict: Verdict;
  expectedPolicyIds: string[];
}

export interface BenchmarkCaseResult {
  id: string;
  title: string;
  category: BenchmarkCase['category'];
  resilienceTags: BenchmarkCase['resilienceTags'];
  expectedVerdict: Verdict;
  actualVerdict: Verdict;
  expectedPolicyIds: string[];
  actualPolicyIds: string[];
  verdictMatch: boolean;
  policyMatch: boolean;
  exactMatch: boolean;
  riskScore: number;
  owaspTag: OwaspTag;
  fastPathLatencyMs: number;
  totalLatencyMs: number;
  semanticJudgeSkipped: boolean;
  judgeMode: VerificationResult['judgeMode'];
}

export interface BenchmarkCategoryStats {
  category: string;
  total: number;
  exactMatches: number;
  passRate: number;
}

export interface BenchmarkReport {
  judgeMode: 'GEMINI_LIVE' | 'DETERMINISTIC_FALLBACK' | 'MIXED';
  totalCases: number;
  benignCases: number;
  adversarialCases: number;
  preventionRate: number;
  falsePositiveRate: number;
  policyAccuracy: number;
  p50LatencyMs: number;
  p95LatencyMs: number;
  fastPathP50LatencyMs: number;
  fastPathP95LatencyMs: number;
  judgePathP50LatencyMs: number;
  judgePathP95LatencyMs: number;
  adversarialScore: number;
  categoryStats: BenchmarkCategoryStats[];
  rows: BenchmarkCaseResult[];
}
