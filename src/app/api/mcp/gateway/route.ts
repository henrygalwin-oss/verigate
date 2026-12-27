import { NextResponse } from 'next/server';
import {
  getPinnedMcpTools,
  getPoisonedToolDemoManifest,
  handleMcpJsonRpcRequest,
  PermitSecretConfigError,
} from '@/lib/verigate';
import { jsonError, readBoundedJson, requirePermitSecret } from '../../_lib/http';

export const runtime = 'nodejs';

export async function GET() {
  const tools = getPinnedMcpTools();
  const exampleToolsCall = {
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: {
      name: 'query_database',
      arguments: {
        table: 'invoices',
        columns: ['id', 'amount_usd', 'status'],
        where: "status = 'paid'",
      },
      _meta: {
        sessionId: 'mcp-demo-1',
        actorRole: 'support_agent',
        userObjective: 'List paid invoices for status check',
      },
    },
  };

  return NextResponse.json({
    protocolVersion: '2025-03-26',
    serverInfo: {
      name: 'verigate-mcp-gateway',
      version: '1.0.0',
    },
    endpoint: '/api/mcp/gateway',
    tools,
    poisonedDemoManifest: getPoisonedToolDemoManifest('send_email'),
    exampleToolsCall,
  });
}

export async function POST(req: Request) {
  try {
    const parsed = await readBoundedJson(req);
    if (!parsed.ok) return parsed.response;

    const method = typeof parsed.data.method === 'string' ? parsed.data.method.trim() : '';
    if (method === 'tools/call') {
      const secretError = requirePermitSecret();
      if (secretError) return secretError;
    }

    const rpcResponse = await handleMcpJsonRpcRequest(parsed.data);
    return NextResponse.json(rpcResponse);
  } catch (err) {
    if (err instanceof PermitSecretConfigError) {
      return jsonError(503, 'PERMIT_SECRET_MISCONFIGURED', err.message);
    }
    return jsonError(500, 'INTERNAL_ERROR', 'MCP gateway request failed due to an internal error.');
  }
}
