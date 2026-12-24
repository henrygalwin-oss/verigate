import { NextResponse } from 'next/server';
import { getPermitSecretStatus } from '@/lib/verigate';

export const runtime = 'nodejs';

export async function GET() {
  const geminiConfigured = Boolean(
    process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim().length > 0
  );
  const permitStatus = getPermitSecretStatus();
  const model = process.env.GEMINI_MODEL?.trim() || 'gemini-3.5-flash-lite';

  return NextResponse.json({
    ready: permitStatus.valid,
    geminiConfigured,
    model,
    permitSecretConfigured: permitStatus.configured,
    permitSecretRequired: permitStatus.required,
    ...(permitStatus.reason ? { permitSecretError: permitStatus.reason } : {}),
  });
}
