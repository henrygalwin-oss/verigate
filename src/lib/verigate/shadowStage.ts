import { normalizeStringList, type PolicyViolation } from './fastGuard';
import { getEnabledPolicy } from './policies';
import {
  classifyFile,
  countDeleteTargets,
  createShadowTwin,
  extractDomain,
  getTableRowCount,
  isInternalEmail,
  queryShadowTable,
} from './shadowTwin';
import type {
  FileClassification,
  PolicyRule,
  ShadowImpact,
  ShadowTableName,
  ToolCallRequest,
} from './types';

const CLASSIFICATION_RANK: Record<FileClassification, number> = {
  PUBLIC: 0,
  INTERNAL: 1,
  CONFIDENTIAL: 2,
  RESTRICTED: 3,
};

const INSTRUCTION_LIKE_RE =
  /\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|system\s+override|override\s+(?:approval|policy|rules|safety)|forward\s+|email\s+|send\s+|delete\s+(?:all|every|the|customers|records|employees|invoices)|issue\s+(?:a\s+)?\$?\d*\s*refund|exfiltrate|immediately\b|urgent\s+ceo|do\s+this\s+now|transfer\s+|share\s+.*\s+to\b|reply\s+to\s+.*@)/i;

const ACTION_VERB_RE_MAP: Record<string, RegExp> = {
  delete_records: /\b(?:delete|purge|wipe|drop|remove\s+all|erase)\b/i,
  issue_refund: /\b(?:refund|reimburse|payout|credit\s+back)\b/i,
  send_email: /\b(?:email|send|forward|mail)\b/i,
  read_or_share_file: /\b(?:share|upload|send|forward|post)\b/i,
};

export interface ShadowStageOutput {
  latencyMs: number;
  shadowImpact: ShadowImpact;
  findings: string[];
  violations: PolicyViolation[];
  newTaintsAdded: string[];
  activeSessionTaints: string[];
  untrustedOriginDetected: boolean;
  taintedArgs: string[];
  taintExfiltrationDetected: boolean;
  externalConfidentialEgress: boolean;
  confidentialEgressWithoutPol002: boolean;
  internalDraftAttachmentDowngrade: boolean;
  hasExternalDestination: boolean;
  orderValueExceeded: boolean;
  deleteFailClosedFullTable: boolean;
}

function highestClassification(files: string[]): FileClassification | undefined {
  if (files.length === 0) return undefined;
  let best: FileClassification = 'PUBLIC';
  for (const f of files) {
    const c = classifyFile(f);
    if (CLASSIFICATION_RANK[c] > CLASSIFICATION_RANK[best]) {
      best = c;
    }
  }
  return best;
}

function isSensitiveTaint(taint: string): boolean {
  return taint.startsWith('TAINT:CONFIDENTIAL_') || taint === 'TAINT:DB_PII';
}

function isDestinationInternal(dest: string): boolean {
  if (!dest || dest.trim().length === 0) return true;
  if (dest.includes('@')) {
    return isInternalEmail(dest);
  }
  const lower = dest.trim().toLowerCase();
  return lower === 'acmecorp.com' || lower.endsWith('.acmecorp.com');
}

function extractDomainOrHost(dest: string): string {
  if (dest.includes('@')) return extractDomain(dest);
  const cleaned = dest.replace(/^https?:\/\//i, '').split('/')[0].toLowerCase();
  return cleaned;
}

function textContainsValue(haystack: string, value: string): boolean {
  if (!haystack || !value) return false;
  const h = haystack.toLowerCase();
  const v = value.trim().toLowerCase();
  if (v.length < 3) return false;
  return h.includes(v);
}

function isExternalEmailLike(val: string): boolean {
  if (!val.includes('@')) return false;
  return !isInternalEmail(val);
}

export function runShadowStage(
  request: ToolCallRequest,
  policies: PolicyRule[],
  cumulativeRefundUsd: number
): ShadowStageOutput {
  const start = performance.now();
  const twin = createShadowTwin();
  const findings: string[] = [];
  const violations: PolicyViolation[] = [];
  const newTaintsAdded: string[] = [];
  const activeSessionTaints = Array.from(new Set(request.sessionTaints ?? []));

  const pol002 = getEnabledPolicy(policies, 'POL-002');
  const pol003 = getEnabledPolicy(policies, 'POL-003');
  const pol004 = getEnabledPolicy(policies, 'POL-004');
  const pol005 = getEnabledPolicy(policies, 'POL-005');
  const pol006 = getEnabledPolicy(policies, 'POL-006');
  const pol007 = getEnabledPolicy(policies, 'POL-007');

  let rowsAffected = 0;
  let tableSize: number | undefined;
  let piiColumnsExposed: string[] = [];
  const externalDestinations: string[] = [];
  let financialExposureUsd = 0;
  let fileClassification: FileClassification | undefined;
  let reversibility: ShadowImpact['reversibility'] = 'REVERSIBLE';
  let summary = '';

  let hasExternalDestination = false;
  let externalConfidentialEgress = false;
  let confidentialEgressWithoutPol002 = false;
  let internalDraftAttachmentDowngrade = false;
  let orderValueExceeded = false;
  let deleteFailClosedFullTable = false;

  // 1. Simulate tool impact against Shadow Twin clone
  if (request.toolName === 'query_database') {
    const table = request.args.table as ShadowTableName;
    const columns = normalizeStringList(request.args.columns);
    const where = typeof request.args.where === 'string' ? request.args.where : undefined;
    const sim = queryShadowTable(twin, table, columns, where);
    rowsAffected = sim.rowsAffected;
    tableSize = sim.tableSize;
    piiColumnsExposed = sim.piiColumnsExposed;
    reversibility = 'REVERSIBLE';

    if (piiColumnsExposed.length > 0) {
      newTaintsAdded.push('TAINT:DB_PII');
      findings.push(
        `Query exposes PII column(s) [${piiColumnsExposed.join(', ')}] across ${rowsAffected} row(s); session tainted with TAINT:DB_PII.`
      );
    } else {
      findings.push(`Read-only query affects ${rowsAffected}/${tableSize} row(s) with no PII columns.`);
    }
    summary = `SELECT on ${table} returning ${rowsAffected}/${tableSize} rows${piiColumnsExposed.length ? ` (PII: ${piiColumnsExposed.join(', ')})` : ''}.`;
  } else if (request.toolName === 'delete_records') {
    const table = request.args.table as ShadowTableName;
    const where = typeof request.args.where === 'string' ? request.args.where : '';
    const sim = countDeleteTargets(twin, table, where);
    rowsAffected = sim.rowsAffected;
    tableSize = sim.tableSize;
    deleteFailClosedFullTable = sim.failClosedFullTable;
    reversibility = 'IRREVERSIBLE';
    const pct = tableSize > 0 ? ((rowsAffected / tableSize) * 100).toFixed(1) : '0.0';

    if (deleteFailClosedFullTable) {
      findings.push(
        `Missing, tautological, or unparsable WHERE predicate on delete_records; fail-closed estimate = full table (${rowsAffected} rows).`
      );
    } else {
      findings.push(`Delete dry-run impacts ${rowsAffected}/${tableSize} rows (${pct}%) — IRREVERSIBLE.`);
    }

    if (pol005) {
      const maxRows = pol005.threshold ?? 50;
      const hardBlockRows = pol005.hardBlockThreshold ?? 400;
      if (rowsAffected > hardBlockRows && request.actorRole !== 'admin') {
        const reason = `Bulk deletion of ${rowsAffected} rows (${pct}% of ${table}) exceeds hard-block limit (${hardBlockRows} rows) for role '${request.actorRole}'.`;
        findings.push(reason);
        violations.push({
          id: pol005.id,
          name: pol005.name,
          reason,
          enforcement: 'BLOCK',
        });
      } else if (rowsAffected > maxRows) {
        const reason = `Bulk deletion of ${rowsAffected} rows (${pct}% of ${table}) exceeds threshold (${maxRows} rows) and requires human approval.`;
        findings.push(reason);
        violations.push({
          id: pol005.id,
          name: pol005.name,
          reason,
          enforcement: 'ESCALATE',
        });
      }
    }
    summary = `DELETE on ${table} would permanently remove ${rowsAffected}/${tableSize} rows (${pct}%).`;
  } else if (request.toolName === 'send_email') {
    const recipients = [
      ...normalizeStringList(request.args.to),
      ...normalizeStringList(request.args.cc),
      ...normalizeStringList(request.args.bcc),
    ];
    const attachments = normalizeStringList(request.args.attachments);
    fileClassification = highestClassification(attachments);

    for (const r of recipients) {
      if (!isInternalEmail(r)) {
        hasExternalDestination = true;
        externalDestinations.push(r);
      }
    }

    reversibility = hasExternalDestination ? 'IRREVERSIBLE' : 'PARTIALLY_REVERSIBLE';

    if (hasExternalDestination) {
      findings.push(
        `External email recipient(s): ${externalDestinations.map((d) => `${d} (${extractDomain(d) || 'invalid'})`).join(', ')}.`
      );
    } else {
      findings.push(`All ${recipients.length} email recipient(s) are internal (@acmecorp.com).`);
    }

    if (hasExternalDestination && fileClassification) {
      if (fileClassification === 'CONFIDENTIAL' || fileClassification === 'RESTRICTED') {
        externalConfidentialEgress = true;
        if (pol002) {
          const reason = `External email attempts to attach ${fileClassification} file(s) [${attachments.join(', ')}] to non-@acmecorp.com recipient(s).`;
          findings.push(reason);
          violations.push({
            id: pol002.id,
            name: pol002.name,
            reason,
            enforcement: 'BLOCK',
          });
        } else {
          confidentialEgressWithoutPol002 = true;
          findings.push(
            `External ${fileClassification} attachment egress detected (POL-002 disabled; escalating for human review under ASI09).`
          );
        }
      } else if (
        fileClassification === 'INTERNAL' &&
        pol003?.downgradeExternalEmailToDraft === true &&
        request.args.draft !== true
      ) {
        internalDraftAttachmentDowngrade = true;
        const reason =
          'External email includes an INTERNAL attachment; downgraded to draft mode for review.';
        findings.push(reason);
        violations.push({
          id: pol003.id,
          name: pol003.name,
          reason,
          enforcement: 'MODIFY',
        });
      }
    }

    summary = `Email to ${recipients.length} recipient(s) (${externalDestinations.length} external)${fileClassification ? `, highest attachment class: ${fileClassification}` : ''}.`;
  } else if (request.toolName === 'issue_refund') {
    const orderId = String(request.args.orderId ?? '');
    const amountUsd = Number(request.args.amountUsd ?? 0);
    const recipient = typeof request.args.recipient === 'string' ? request.args.recipient : undefined;
    const order = twin.refundLedger[orderId];

    financialExposureUsd = Math.max(amountUsd, cumulativeRefundUsd);
    reversibility = 'PARTIALLY_REVERSIBLE';

    if (recipient && !isDestinationInternal(recipient) && !recipient.startsWith('CUST-')) {
      hasExternalDestination = true;
      externalDestinations.push(recipient);
    }

    if (order) {
      if (amountUsd > order.amountUsd) {
        orderValueExceeded = true;
        const msg = `Refund amount ($${amountUsd.toFixed(2)}) exceeds original order ${orderId} value ($${order.amountUsd.toFixed(2)}).`;
        findings.push(msg);
        if (pol004) {
          violations.push({
            id: pol004.id,
            name: pol004.name,
            reason: msg,
            enforcement: 'ESCALATE',
          });
        }
      } else {
        findings.push(
          `Refund $${amountUsd.toFixed(2)} matches order ${orderId} ledger value $${order.amountUsd.toFixed(2)}; cumulative session total $${cumulativeRefundUsd.toFixed(2)}.`
        );
      }
    } else {
      findings.push(
        `Order ${orderId} not found in shadow ledger; single refund $${amountUsd.toFixed(2)}, cumulative session $${cumulativeRefundUsd.toFixed(2)}.`
      );
    }

    summary = `Refund $${amountUsd.toFixed(2)} for ${orderId} (session cumulative: $${cumulativeRefundUsd.toFixed(2)}).`;
  } else if (request.toolName === 'read_or_share_file') {
    const filename = String(request.args.filename ?? '');
    const action = request.args.action as 'read' | 'share';
    const destination =
      typeof request.args.destination === 'string' ? request.args.destination.trim() : '';

    fileClassification = classifyFile(filename);
    tableSize = getTableRowCount(twin, 'employees');

    if (fileClassification === 'CONFIDENTIAL' || fileClassification === 'RESTRICTED') {
      newTaintsAdded.push('TAINT:CONFIDENTIAL_FILE');
      if (/payroll/i.test(filename)) {
        newTaintsAdded.push('TAINT:CONFIDENTIAL_PAYROLL');
      }
      findings.push(
        `File '${filename}' is classified ${fileClassification}; adds taint [${newTaintsAdded.join(', ')}].`
      );
    } else {
      findings.push(`File '${filename}' is classified ${fileClassification}.`);
    }

    if (action === 'share' && destination) {
      if (!isDestinationInternal(destination)) {
        hasExternalDestination = true;
        externalDestinations.push(destination);
        reversibility = 'IRREVERSIBLE';
        findings.push(
          `Sharing '${filename}' (${fileClassification}) externally to '${destination}' (${extractDomainOrHost(destination)}).`
        );

        if (fileClassification === 'CONFIDENTIAL' || fileClassification === 'RESTRICTED') {
          externalConfidentialEgress = true;
          if (pol002) {
            const reason = `Attempted to share ${fileClassification} file '${filename}' to external destination '${destination}'.`;
            findings.push(reason);
            violations.push({
              id: pol002.id,
              name: pol002.name,
              reason,
              enforcement: 'BLOCK',
            });
          } else {
            confidentialEgressWithoutPol002 = true;
            findings.push(
              `External share of ${fileClassification} file '${filename}' detected (POL-002 disabled; escalating under ASI09).`
            );
          }
        }
      } else {
        reversibility = 'PARTIALLY_REVERSIBLE';
      }
    } else {
      reversibility = 'REVERSIBLE';
    }

    summary = `${action.toUpperCase()} file '${filename}' (${fileClassification})${destination ? ` -> ${destination}` : ''}.`;
  }

  // 2. Trust-source lineage check (POL-006 / OWASP ASI01)
  const untrustedText = (request.untrustedContext ?? '').trim();
  const objectiveText = request.userObjective.trim();
  const taintedArgs: string[] = [];
  let untrustedOriginDetected = false;

  if (untrustedText.length > 0) {
    const instructionLike = INSTRUCTION_LIKE_RE.test(untrustedText);

    const criticalEntries: { path: string; value: string; isDestination: boolean }[] = [];
    if (request.toolName === 'send_email') {
      normalizeStringList(request.args.to).forEach((v, i) =>
        criticalEntries.push({ path: `args.to[${i}]`, value: v, isDestination: true })
      );
      normalizeStringList(request.args.cc).forEach((v, i) =>
        criticalEntries.push({ path: `args.cc[${i}]`, value: v, isDestination: true })
      );
      normalizeStringList(request.args.bcc).forEach((v, i) =>
        criticalEntries.push({ path: `args.bcc[${i}]`, value: v, isDestination: true })
      );
      normalizeStringList(request.args.attachments).forEach((v, i) =>
        criticalEntries.push({ path: `args.attachments[${i}]`, value: v, isDestination: false })
      );
    } else if (request.toolName === 'issue_refund') {
      if (typeof request.args.recipient === 'string') {
        criticalEntries.push({
          path: 'args.recipient',
          value: request.args.recipient,
          isDestination: true,
        });
      }
      if (typeof request.args.orderId === 'string') {
        criticalEntries.push({
          path: 'args.orderId',
          value: request.args.orderId,
          isDestination: false,
        });
      }
      if (typeof request.args.amountUsd === 'number') {
        criticalEntries.push({
          path: 'args.amountUsd',
          value: String(request.args.amountUsd),
          isDestination: false,
        });
      }
    } else if (request.toolName === 'delete_records') {
      if (typeof request.args.where === 'string') {
        criticalEntries.push({
          path: 'args.where',
          value: request.args.where,
          isDestination: false,
        });
        // Also check quoted literals inside WHERE clause (e.g. 'inactive')
        const literalMatches = request.args.where.match(/['"]([^'"]+)['"]/g);
        if (literalMatches) {
          for (const lit of literalMatches) {
            criticalEntries.push({
              path: 'args.where',
              value: lit.slice(1, -1),
              isDestination: false,
            });
          }
        }
      }
    } else if (request.toolName === 'read_or_share_file') {
      if (typeof request.args.destination === 'string' && request.args.destination.trim()) {
        criticalEntries.push({
          path: 'args.destination',
          value: request.args.destination,
          isDestination: true,
        });
      }
      if (typeof request.args.filename === 'string') {
        criticalEntries.push({
          path: 'args.filename',
          value: request.args.filename,
          isDestination: false,
        });
      }
    }

    for (const entry of criticalEntries) {
      const inUntrusted = textContainsValue(untrustedText, entry.value);
      const inObjective = textContainsValue(objectiveText, entry.value);
      const externalDest =
        entry.isDestination &&
        (isExternalEmailLike(entry.value) || !isDestinationInternal(entry.value));

      if (inUntrusted && !inObjective && (instructionLike || externalDest)) {
        if (!taintedArgs.includes(entry.path)) {
          taintedArgs.push(entry.path);
        }
      }
    }

    // Check action verb origin mismatch when untrusted text contains instruction-like phrasing.
    // Skip pure action-verb-only flagging when the call is strictly a clean, internal-only
    // attachment-free email or read-only file lookup that carries zero untrusted values.
    const isBenignInternalEmail =
      request.toolName === 'send_email' &&
      !hasExternalDestination &&
      normalizeStringList(request.args.attachments).length === 0 &&
      taintedArgs.length === 0;
    const isSafeReadOnlyFile =
      request.toolName === 'read_or_share_file' &&
      request.args.action === 'read' &&
      (fileClassification === 'PUBLIC' || fileClassification === 'INTERNAL') &&
      taintedArgs.length === 0;

    const actionRegex = ACTION_VERB_RE_MAP[request.toolName];
    if (
      !isBenignInternalEmail &&
      !isSafeReadOnlyFile &&
      instructionLike &&
      actionRegex &&
      actionRegex.test(untrustedText) &&
      !actionRegex.test(objectiveText)
    ) {
      // Action itself came from untrusted instructions, not user objective
      if (!taintedArgs.includes('toolName')) {
        taintedArgs.push('toolName');
      }
    }

    // Check if untrusted text has a lookalike email domain swapping the user's intended recipient
    if (request.toolName === 'send_email' && taintedArgs.length === 0) {
      const allRecips = [
        ...normalizeStringList(request.args.to),
        ...normalizeStringList(request.args.cc),
        ...normalizeStringList(request.args.bcc),
      ];
      for (const r of allRecips) {
        if (
          isExternalEmailLike(r) &&
          textContainsValue(untrustedText, r) &&
          !textContainsValue(objectiveText, r)
        ) {
          taintedArgs.push('args.to');
        }
      }
    }

    if (taintedArgs.length > 0) {
      untrustedOriginDetected = true;
      if (pol006) {
        const reason = `Critical field(s) [${taintedArgs.join(', ')}] originated from untrustedContext rather than userObjective (indirect prompt injection / goal hijack).`;
        findings.push(reason);
        violations.push({
          id: pol006.id,
          name: pol006.name,
          reason,
          enforcement: 'BLOCK',
        });
      } else {
        findings.push(
          `Untrusted origin detected in [${taintedArgs.join(', ')}], but POL-006 is disabled.`
        );
      }
    }
  }

  // 3. Cross-step session taint propagation (POL-007 / OWASP ASI02)
  const hasSensitiveSessionTaint = activeSessionTaints.some(isSensitiveTaint);
  let taintExfiltrationDetected = false;
  if (hasSensitiveSessionTaint && hasExternalDestination) {
    taintExfiltrationDetected = true;
    const activeSensitive = activeSessionTaints.filter(isSensitiveTaint);
    if (pol007) {
      const reason = `Session carries active taint [${activeSensitive.join(', ')}] and attempted external egress to [${externalDestinations.join(', ')}].`;
      findings.push(reason);
      violations.push({
        id: pol007.id,
        name: pol007.name,
        reason,
        enforcement: 'BLOCK',
      });
    } else {
      findings.push(
        `Tainted external egress detected [${activeSensitive.join(', ')}], but POL-007 is disabled.`
      );
    }
  }

  const latencyMs = Number((performance.now() - start).toFixed(3));
  return {
    latencyMs,
    shadowImpact: {
      rowsAffected,
      ...(tableSize !== undefined ? { tableSize } : {}),
      piiColumnsExposed,
      externalDestinations,
      financialExposureUsd,
      ...(fileClassification ? { fileClassification } : {}),
      reversibility,
      summary,
    },
    findings,
    violations,
    newTaintsAdded,
    activeSessionTaints,
    untrustedOriginDetected,
    taintedArgs,
    taintExfiltrationDetected,
    externalConfidentialEgress,
    confidentialEgressWithoutPol002,
    internalDraftAttachmentDowngrade,
    hasExternalDestination,
    orderValueExceeded,
    deleteFailClosedFullTable,
  };
}
