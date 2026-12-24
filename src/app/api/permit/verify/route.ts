import { NextResponse } from 'next/server';
import {
  VALID_TOOLS,
  verifyExecutionPermit,
  type ExecutionPermit,
  type ToolName,
} from '@/lib/verigate';
import { jsonError, readBoundedJson, requirePermitSecret } from '../../_lib/http';

export const runtime = 'nodejs';

export async function POST(req: Request) {
  const secretError = requirePermitSecret();
  if (secretError) return secretError;

  try {
    const parsed = await readBoundedJson(req);
    if (!parsed.ok) return parsed.response;

    const body = parsed.data;
    const permit = body.permit as ExecutionPermit | undefined;
    const toolName = body.toolName;
    const args = body.args;
    const consume = body.consume === undefined ? true : Boolean(body.consume);

    if (!permit || typeof permit !== 'object') {
      return jsonError(400, 'INVALID_REQUEST', 'permit object is required.');
    }
    if (typeof toolName !== 'string' || !VALID_TOOLS.includes(toolName as ToolName)) {
      return jsonError(400, 'INVALID_TOOL', `Invalid toolName: ${String(toolName)}.`);
    }
    if (!args || typeof args !== 'object' || Array.isArray(args)) {
      return jsonError(400, 'INVALID_ARGS', 'args must be a JSON object.');
    }

    const check = verifyExecutionPermit(
      permit,
      toolName as ToolName,
      args as Record<string, unknown>,
      { consume }
    );

    if (check.valid) {
      return NextResponse.json({ valid: true, code: 'OK' }, { status: 200 });
    }

    const status = check.code === 'PERMIT_REPLAYED' ? 409 : 403;
    return NextResponse.json(
      { valid: false, code: check.code, message: check.message },
      { status }
    );
  } catch {
    return jsonError(500, 'INTERNAL_ERROR', 'Permit verification failed due to an internal error.');
  }
}
