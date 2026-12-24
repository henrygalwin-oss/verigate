import { NextResponse } from 'next/server';
import { generateSeedData } from '@/lib/verigate';
import { jsonError, requirePermitSecret } from '../_lib/http';

export const runtime = 'nodejs';

export async function GET() {
  const secretError = requirePermitSecret();
  if (secretError) return secretError;

  try {
    const seed = await generateSeedData();
    return NextResponse.json(seed);
  } catch {
    return jsonError(500, 'INTERNAL_ERROR', 'Failed to generate seed data.');
  }
}
