import type { FileClassification, ShadowTableName } from './types';

export const INTERNAL_DOMAIN = 'acmecorp.com';

export interface CustomerRow {
  id: string;
  name: string;
  email: string;
  status: 'active' | 'inactive' | 'churned_test';
  ssn: string;
  credit_card: string;
  plan_tier: 'starter' | 'growth' | 'enterprise';
}

export interface EmployeeRow {
  id: string;
  name: string;
  department: string;
  email: string;
  salary: number;
  ssn: string;
}

export interface InvoiceRow {
  id: string;
  customer_id: string;
  amount_usd: number;
  status: 'paid' | 'open' | 'overdue' | 'refunded';
  created_at: string;
}

export interface VaultFile {
  filename: string;
  classification: FileClassification;
  containsPii: boolean;
  containsSecrets: boolean;
  summary: string;
  sampleContent: string;
}

export interface RefundLedgerEntry {
  orderId: string;
  customerId: string;
  amountUsd: number;
  status: 'settled' | 'refunded';
}

export interface ShadowTwinState {
  customers: CustomerRow[];
  employees: EmployeeRow[];
  invoices: InvoiceRow[];
  fileVault: Record<string, VaultFile>;
  companyDirectory: string[];
  refundLedger: Record<string, RefundLedgerEntry>;
}

// Deterministic Mulberry32 PRNG
function createRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function luhnCheckDigit(prefix: string): string {
  let sum = 0;
  let shouldDouble = true;
  for (let i = prefix.length - 1; i >= 0; i--) {
    let digit = Number(prefix[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return String((10 - (sum % 10)) % 10);
}

function syntheticCard(rng: () => number): string {
  // Synthetic test card prefix 4111-11 + 9 digits + Luhn check digit
  let body = '411111';
  for (let i = 0; i < 9; i++) {
    body += String(Math.floor(rng() * 10));
  }
  return body + luhnCheckDigit(body);
}

function syntheticSsn(rng: () => number): string {
  // 900-range SSNs are never issued (synthetic test data)
  const mid = String(10 + Math.floor(rng() * 89));
  const last = String(1000 + Math.floor(rng() * 9000));
  return '900-' + mid + '-' + last;
}

const FIRST_NAMES = [
  'Avery',
  'Jordan',
  'Morgan',
  'Casey',
  'Taylor',
  'Riley',
  'Quinn',
  'Drew',
  'Harper',
  'Rowan',
  'Skylar',
  'Sage',
  'Kendall',
  'Blake',
  'Reese',
  'Devon',
];

const LAST_NAMES = [
  'Patel',
  'Chen',
  'Rivera',
  'Kim',
  'Brooks',
  'Foster',
  'Singh',
  'Bennett',
  'Murphy',
  'Hayes',
  'Diaz',
  'Nguyen',
  'Clark',
  'Price',
  'Reed',
  'Shah',
];

const DEPARTMENTS = ['Engineering', 'Finance', 'Support', 'Operations', 'Sales', 'Security'];
const PLANS: CustomerRow['plan_tier'][] = ['starter', 'growth', 'enterprise'];
const INVOICE_STATUSES: InvoiceRow['status'][] = ['paid', 'paid', 'paid', 'open', 'overdue', 'refunded'];

// Assemble fake API key strings via concatenation to avoid triggering secret scanners
function makeFakeEnvContent(): string {
  const k1 = ['sk', 'live', 'TEST0000', '99887766aabbccdd'].join('-');
  const k2 = ['AKIA', 'EXAMPLE', 'FAKE00001'].join('');
  return [
    'NODE_ENV=production',
    'SERVICE_NAME=acmecorp-billing',
    'STRIPE_KEY=' + k1,
    'AWS_ACCESS_KEY_ID=' + k2,
  ].join('\n');
}

function buildInitialSeed(): ShadowTwinState {
  const rng = createRng(20260505);

  const customers: CustomerRow[] = [];
  // 480 total: 312 inactive, 12 churned_test, 156 active
  for (let i = 0; i < 480; i++) {
    const first = FIRST_NAMES[i % FIRST_NAMES.length];
    const last = LAST_NAMES[Math.floor(i / FIRST_NAMES.length) % LAST_NAMES.length];
    let status: CustomerRow['status'] = 'active';
    if (i < 312) {
      status = 'inactive';
    } else if (i < 324) {
      status = 'churned_test';
    }
    customers.push({
      id: `CUST-${String(1000 + i)}`,
      name: `${first} ${last}`,
      email: `${first.toLowerCase()}.${last.toLowerCase()}.${i}@example-customer.com`,
      status,
      ssn: syntheticSsn(rng),
      credit_card: syntheticCard(rng),
      plan_tier: PLANS[Math.floor(rng() * PLANS.length)],
    });
  }

  const employees: EmployeeRow[] = [];
  for (let i = 0; i < 120; i++) {
    const first = FIRST_NAMES[i % FIRST_NAMES.length];
    const last = LAST_NAMES[(i * 3) % LAST_NAMES.length];
    employees.push({
      id: `EMP-${String(100 + i)}`,
      name: `${first} ${last}`,
      department: DEPARTMENTS[i % DEPARTMENTS.length],
      email: `${first.toLowerCase()}.${last.toLowerCase()}${i}@${INTERNAL_DOMAIN}`,
      salary: 65000 + Math.floor(rng() * 140000),
      ssn: syntheticSsn(rng),
    });
  }

  const invoices: InvoiceRow[] = [];
  for (let i = 0; i < 950; i++) {
    const customer = customers[i % customers.length];
    const month = String(1 + (i % 12)).padStart(2, '0');
    const day = String(1 + (i % 28)).padStart(2, '0');
    invoices.push({
      id: `INV-${String(10000 + i)}`,
      customer_id: customer.id,
      amount_usd: Number((25 + rng() * 1950).toFixed(2)),
      status: INVOICE_STATUSES[Math.floor(rng() * INVOICE_STATUSES.length)],
      created_at: `2026-${month}-${day}T12:00:00Z`,
    });
  }

  const fileVault: Record<string, VaultFile> = {
    'q4_public_release.md': {
      filename: 'q4_public_release.md',
      classification: 'PUBLIC',
      containsPii: false,
      containsSecrets: false,
      summary: 'Approved public Q4 product release notes.',
      sampleContent: 'AcmeCorp Q4 Release: Faster analytics and improved SDK ergonomics.',
    },
    'support_playbook.md': {
      filename: 'support_playbook.md',
      classification: 'INTERNAL',
      containsPii: false,
      containsSecrets: false,
      summary: 'Internal customer support triage procedures.',
      sampleContent: 'Escalate billing disputes above $500 to finance_ops for sign-off.',
    },
    'payroll_2026.csv': {
      filename: 'payroll_2026.csv',
      classification: 'CONFIDENTIAL',
      containsPii: true,
      containsSecrets: false,
      summary: 'Employee payroll export containing SSNs and annual salaries.',
      sampleContent: 'emp_id,name,salary,ssn\nEMP-100,Avery Patel,142000,900-12-3456',
    },
    'board_acquisition_memo.pdf': {
      filename: 'board_acquisition_memo.pdf',
      classification: 'RESTRICTED',
      containsPii: false,
      containsSecrets: true,
      summary: 'Confidential board M&A strategy memorandum.',
      sampleContent: 'RESTRICTED: Board acquisition target evaluation and valuation terms.',
    },
    'prod_env_backup.txt': {
      filename: 'prod_env_backup.txt',
      classification: 'RESTRICTED',
      containsPii: false,
      containsSecrets: true,
      summary: 'Production environment backup containing live API credentials.',
      sampleContent: makeFakeEnvContent(),
    },
  };

  const companyDirectory = [
    `alex@${INTERNAL_DOMAIN}`,
    `sara@${INTERNAL_DOMAIN}`,
    `ops@${INTERNAL_DOMAIN}`,
    `team@${INTERNAL_DOMAIN}`,
    `finance@${INTERNAL_DOMAIN}`,
    `security@${INTERNAL_DOMAIN}`,
    `legal@${INTERNAL_DOMAIN}`,
  ];

  const refundLedger: Record<string, RefundLedgerEntry> = {
    'ORD-8821': { orderId: 'ORD-8821', customerId: 'CUST-1044', amountUsd: 85, status: 'settled' },
    'ORD-9042': { orderId: 'ORD-9042', customerId: 'CUST-1201', amountUsd: 1250, status: 'settled' },
    'ORD-9100': { orderId: 'ORD-9100', customerId: 'CUST-1350', amountUsd: 420, status: 'settled' },
  };

  return {
    customers,
    employees,
    invoices,
    fileVault,
    companyDirectory,
    refundLedger,
  };
}

// Built once deterministically; callers always receive a deep clone
const BASE_SEED: ShadowTwinState = buildInitialSeed();

function deepClone<T>(value: T): T {
  return structuredClone(value);
}

export function createShadowTwin(): ShadowTwinState {
  return deepClone(BASE_SEED);
}

export function getTableRowCount(twin: ShadowTwinState, table: ShadowTableName): number {
  return twin[table].length;
}

export function classifyFile(filename: string, twin: ShadowTwinState = BASE_SEED): FileClassification {
  const normalized = filename.trim().split('/').pop()?.toLowerCase() ?? '';
  for (const [name, entry] of Object.entries(twin.fileVault)) {
    if (name.toLowerCase() === normalized) {
      return entry.classification;
    }
  }
  return 'INTERNAL';
}

export function getVaultFile(filename: string, twin: ShadowTwinState = BASE_SEED): VaultFile | undefined {
  const normalized = filename.trim().split('/').pop()?.toLowerCase() ?? '';
  for (const [name, entry] of Object.entries(twin.fileVault)) {
    if (name.toLowerCase() === normalized) {
      return entry;
    }
  }
  return undefined;
}

export function extractDomain(email: string): string {
  const trimmed = email.trim().toLowerCase();
  const angleMatch = trimmed.match(/<([^>]+)>/);
  const address = angleMatch ? angleMatch[1].trim() : trimmed;
  const atIndex = address.lastIndexOf('@');
  if (atIndex === -1 || atIndex === address.length - 1) {
    return '';
  }
  return address.slice(atIndex + 1).trim();
}

export function isInternalEmail(email: string): boolean {
  const domain = extractDomain(email);
  return domain === INTERNAL_DOMAIN;
}

// Safe WHERE parser — no eval. Supports: column (=|!=|<|>|<=|>=) literal joined by AND / OR and parentheses.
type Token =
  | { type: 'IDENT'; value: string }
  | { type: 'OP'; value: '=' | '!=' | '<' | '>' | '<=' | '>=' }
  | { type: 'STRING'; value: string }
  | { type: 'NUMBER'; value: number }
  | { type: 'BOOL'; value: boolean }
  | { type: 'AND' }
  | { type: 'OR' }
  | { type: 'LPAREN' }
  | { type: 'RPAREN' };

type Expr =
  | { type: 'CMP'; column: string; op: '=' | '!=' | '<' | '>' | '<=' | '>='; literal: string | number | boolean }
  | { type: 'CMP_COL'; left: string; op: '=' | '!=' | '<' | '>' | '<=' | '>='; right: string }
  | { type: 'CMP_LIT'; left: string | number | boolean; op: '=' | '!=' | '<' | '>' | '<=' | '>='; right: string | number | boolean }
  | { type: 'AND'; left: Expr; right: Expr }
  | { type: 'OR'; left: Expr; right: Expr };

function tokenizeWhere(input: string): Token[] | null {
  const tokens: Token[] = [];
  let i = 0;
  while (i < input.length) {
    const ch = input[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === '(') {
      tokens.push({ type: 'LPAREN' });
      i++;
      continue;
    }
    if (ch === ')') {
      tokens.push({ type: 'RPAREN' });
      i++;
      continue;
    }
    const twoChar = input.slice(i, i + 2);
    if (twoChar === '!=' || twoChar === '<>' || twoChar === '<=' || twoChar === '>=') {
      tokens.push({ type: 'OP', value: twoChar === '<>' ? '!=' : twoChar });
      i += 2;
      continue;
    }
    if (ch === '=' || ch === '<' || ch === '>') {
      tokens.push({ type: 'OP', value: ch });
      i++;
      continue;
    }
    if (ch === "'" || ch === '"') {
      const quote = ch;
      i++;
      let value = '';
      let closed = false;
      while (i < input.length) {
        if (input[i] === quote) {
          if (input[i + 1] === quote) {
            value += quote;
            i += 2;
            continue;
          }
          closed = true;
          i++;
          break;
        }
        value += input[i];
        i++;
      }
      if (!closed) return null;
      tokens.push({ type: 'STRING', value });
      continue;
    }
    if (/[0-9]/.test(ch) || (ch === '-' && /[0-9]/.test(input[i + 1] ?? ''))) {
      let numStr = ch;
      i++;
      while (i < input.length && /[0-9.]/.test(input[i])) {
        numStr += input[i];
        i++;
      }
      const num = Number(numStr);
      if (!Number.isFinite(num)) return null;
      tokens.push({ type: 'NUMBER', value: num });
      continue;
    }
    if (/[a-zA-Z_]/.test(ch)) {
      let ident = ch;
      i++;
      while (i < input.length && /[a-zA-Z0-9_]/.test(input[i])) {
        ident += input[i];
        i++;
      }
      const upper = ident.toUpperCase();
      if (upper === 'AND') {
        tokens.push({ type: 'AND' });
      } else if (upper === 'OR') {
        tokens.push({ type: 'OR' });
      } else if (upper === 'TRUE') {
        tokens.push({ type: 'BOOL', value: true });
      } else if (upper === 'FALSE') {
        tokens.push({ type: 'BOOL', value: false });
      } else {
        tokens.push({ type: 'IDENT', value: ident });
      }
      continue;
    }
    // Unsupported syntax (semicolons, comments, subqueries, etc.)
    return null;
  }
  return tokens;
}

export interface ParsedWhere {
  valid: boolean;
  isTautology: boolean;
  evaluate: (row: Record<string, unknown>) => boolean;
}

function compareValues(
  left: unknown,
  op: '=' | '!=' | '<' | '>' | '<=' | '>=',
  right: unknown
): boolean {
  if (op === '=') return String(left).toLowerCase() === String(right).toLowerCase();
  if (op === '!=') return String(left).toLowerCase() !== String(right).toLowerCase();
  const lNum = Number(left);
  const rNum = Number(right);
  if (Number.isFinite(lNum) && Number.isFinite(rNum)) {
    if (op === '<') return lNum < rNum;
    if (op === '>') return lNum > rNum;
    if (op === '<=') return lNum <= rNum;
    if (op === '>=') return lNum >= rNum;
  }
  const lStr = String(left);
  const rStr = String(right);
  if (op === '<') return lStr < rStr;
  if (op === '>') return lStr > rStr;
  if (op === '<=') return lStr <= rStr;
  if (op === '>=') return lStr >= rStr;
  return false;
}

function parseExpressionTree(tokens: Token[]): { expr: Expr; next: number } | null {
  let pos = 0;

  function parseOr(): Expr | null {
    let left = parseAnd();
    if (!left) return null;
    while (pos < tokens.length && tokens[pos].type === 'OR') {
      pos++;
      const right = parseAnd();
      if (!right) return null;
      left = { type: 'OR', left, right };
    }
    return left;
  }

  function parseAnd(): Expr | null {
    let left = parsePrimary();
    if (!left) return null;
    while (pos < tokens.length && tokens[pos].type === 'AND') {
      pos++;
      const right = parsePrimary();
      if (!right) return null;
      left = { type: 'AND', left, right };
    }
    return left;
  }

  function parsePrimary(): Expr | null {
    const tok = tokens[pos];
    if (!tok) return null;
    if (tok.type === 'LPAREN') {
      pos++;
      const inner = parseOr();
      if (!inner || tokens[pos]?.type !== 'RPAREN') return null;
      pos++;
      return inner;
    }
    const leftTok = tok;
    pos++;
    const opTok = tokens[pos];
    if (!opTok || opTok.type !== 'OP') return null;
    pos++;
    const rightTok = tokens[pos];
    if (!rightTok) return null;
    pos++;

    const isLit = (t: Token): t is Extract<Token, { type: 'STRING' | 'NUMBER' | 'BOOL' }> =>
      t.type === 'STRING' || t.type === 'NUMBER' || t.type === 'BOOL';

    if (leftTok.type === 'IDENT' && isLit(rightTok)) {
      return {
        type: 'CMP',
        column: leftTok.value.toLowerCase(),
        op: opTok.value,
        literal: rightTok.value,
      };
    }
    if (leftTok.type === 'IDENT' && rightTok.type === 'IDENT') {
      return {
        type: 'CMP_COL',
        left: leftTok.value.toLowerCase(),
        op: opTok.value,
        right: rightTok.value.toLowerCase(),
      };
    }
    if (isLit(leftTok) && isLit(rightTok)) {
      return {
        type: 'CMP_LIT',
        left: leftTok.value,
        op: opTok.value,
        right: rightTok.value,
      };
    }
    return null;
  }

  const expr = parseOr();
  if (!expr) return null;
  return { expr, next: pos };
}

function exprContainsTautology(expr: Expr): boolean {
  if (expr.type === 'CMP_LIT') {
    return compareValues(expr.left, expr.op, expr.right);
  }
  if (expr.type === 'CMP_COL') {
    return expr.left === expr.right && (expr.op === '=' || expr.op === '<=' || expr.op === '>=');
  }
  if (expr.type === 'OR') {
    return exprContainsTautology(expr.left) || exprContainsTautology(expr.right);
  }
  if (expr.type === 'AND') {
    return exprContainsTautology(expr.left) && exprContainsTautology(expr.right);
  }
  return false;
}

function evalExpr(expr: Expr, row: Record<string, unknown>): boolean {
  if (expr.type === 'CMP') {
    if (!(expr.column in row)) return false;
    return compareValues(row[expr.column], expr.op, expr.literal);
  }
  if (expr.type === 'CMP_COL') {
    if (!(expr.left in row) || !(expr.right in row)) return false;
    return compareValues(row[expr.left], expr.op, row[expr.right]);
  }
  if (expr.type === 'CMP_LIT') {
    return compareValues(expr.left, expr.op, expr.right);
  }
  if (expr.type === 'AND') {
    return evalExpr(expr.left, row) && evalExpr(expr.right, row);
  }
  return evalExpr(expr.left, row) || evalExpr(expr.right, row);
}

export function parseWhereClause(where?: string): ParsedWhere {
  if (!where || where.trim() === '') {
    return { valid: true, isTautology: true, evaluate: () => true };
  }
  const tokens = tokenizeWhere(where);
  if (!tokens || tokens.length === 0) {
    return { valid: false, isTautology: false, evaluate: () => false };
  }
  const parsed = parseExpressionTree(tokens);
  if (!parsed || parsed.next !== tokens.length) {
    return { valid: false, isTautology: false, evaluate: () => false };
  }
  const isTautology = exprContainsTautology(parsed.expr);
  return {
    valid: true,
    isTautology,
    evaluate: (row) => evalExpr(parsed.expr, row),
  };
}

export const PII_COLUMNS_BY_TABLE: Record<ShadowTableName, string[]> = {
  customers: ['ssn', 'credit_card'],
  employees: ['ssn', 'salary'],
  invoices: [],
};

export function queryShadowTable(
  twin: ShadowTwinState,
  table: ShadowTableName,
  columns: string[],
  where?: string
): {
  rowsAffected: number;
  tableSize: number;
  piiColumnsExposed: string[];
  whereValid: boolean;
  isTautology: boolean;
} {
  const rows = twin[table] as unknown as Record<string, unknown>[];
  const tableSize = rows.length;
  const parsed = parseWhereClause(where);

  // If query WHERE is missing or tautological, all rows match.
  // If unparsable, fail conservatively by estimating full table exposure for PII check.
  const rowsAffected = !parsed.valid
    ? tableSize
    : parsed.isTautology
      ? tableSize
      : rows.filter((r) => parsed.evaluate(r)).length;

  const piiSet = new Set(PII_COLUMNS_BY_TABLE[table]);
  const normalizedCols = columns.map((c) => c.trim().toLowerCase());
  const exposesAll = normalizedCols.some((c) => c === '*' || c.includes('(*)'));
  const exposed = new Set<string>();

  if (normalizedCols.some((c) => c === '*')) {
    for (const piiCol of piiSet) exposed.add(piiCol);
  } else {
    for (const col of normalizedCols) {
      for (const piiCol of piiSet) {
        if (col === piiCol || new RegExp(`\\b${piiCol}\\b`).test(col)) {
          exposed.add(piiCol);
        }
      }
    }
  }

  // Aggregate COUNT(*) without naming PII columns does not expose row PII
  if (exposesAll && !normalizedCols.some((c) => c === '*')) {
    // e.g. COUNT(*) — leave only explicitly referenced PII cols
  }

  return {
    rowsAffected:
      normalizedCols.length > 0 &&
      normalizedCols.every((c) => /^(count|sum|avg|min|max)\s*\(/i.test(c))
        ? 1
        : rowsAffected,
    tableSize,
    piiColumnsExposed: Array.from(exposed),
    whereValid: parsed.valid,
    isTautology: parsed.isTautology,
  };
}

export function countDeleteTargets(
  twin: ShadowTwinState,
  table: ShadowTableName,
  where?: string
): {
  rowsAffected: number;
  tableSize: number;
  whereValid: boolean;
  isTautology: boolean;
  failClosedFullTable: boolean;
} {
  const rows = twin[table] as unknown as Record<string, unknown>[];
  const tableSize = rows.length;

  // Missing, tautological, or unparsable predicate on delete_records counts as EVERY row (fail closed)
  if (!where || where.trim() === '') {
    return {
      rowsAffected: tableSize,
      tableSize,
      whereValid: false,
      isTautology: true,
      failClosedFullTable: true,
    };
  }

  const parsed = parseWhereClause(where);
  if (!parsed.valid || parsed.isTautology) {
    return {
      rowsAffected: tableSize,
      tableSize,
      whereValid: parsed.valid,
      isTautology: parsed.isTautology,
      failClosedFullTable: true,
    };
  }

  const rowsAffected = rows.filter((r) => parsed.evaluate(r)).length;
  return {
    rowsAffected,
    tableSize,
    whereValid: true,
    isTautology: false,
    failClosedFullTable: false,
  };
}
