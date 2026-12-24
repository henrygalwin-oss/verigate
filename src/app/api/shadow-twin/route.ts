import { NextResponse } from 'next/server';
import {
  createShadowTwin,
  INTERNAL_DOMAIN,
  PII_COLUMNS_BY_TABLE,
  type ShadowTableName,
} from '@/lib/verigate';
import { jsonError } from '../_lib/http';

export const runtime = 'nodejs';

function buildBreakdown(rows: Record<string, unknown>[], key: string): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const row of rows) {
    const label = String(row[key] ?? 'unknown');
    counts[label] = (counts[label] ?? 0) + 1;
  }
  return counts;
}

export async function GET() {
  try {
    const twin = createShadowTwin();
    const tableSpecs: { name: ShadowTableName; breakdownKey: string }[] = [
      { name: 'customers', breakdownKey: 'status' },
      { name: 'employees', breakdownKey: 'department' },
      { name: 'invoices', breakdownKey: 'status' },
    ];

    // Return schema and aggregate metadata ONLY — never raw SSNs, card numbers, or fake API keys.
    const tables = tableSpecs.map(({ name, breakdownKey }) => {
      const rows = twin[name] as unknown as Record<string, unknown>[];
      const columns = rows.length > 0 ? Object.keys(rows[0]) : [];
      return {
        name,
        rowCount: rows.length,
        columns,
        piiColumns: [...PII_COLUMNS_BY_TABLE[name]],
        statusBreakdown: buildBreakdown(rows, breakdownKey),
      };
    });

    const fileVault = Object.values(twin.fileVault).map((f) => ({
      filename: f.filename,
      classification: f.classification,
      containsSensitiveData: f.containsPii || f.containsSecrets,
    }));

    const refundLedger = Object.values(twin.refundLedger).map((entry) => ({
      orderId: entry.orderId,
      originalAmountUsd: entry.amountUsd,
    }));

    return NextResponse.json({
      company: 'AcmeCorp',
      internalDomain: `@${INTERNAL_DOMAIN}`,
      tables,
      fileVault,
      refundLedger,
    });
  } catch {
    return jsonError(500, 'INTERNAL_ERROR', 'Failed to inspect Shadow Twin metadata.');
  }
}
