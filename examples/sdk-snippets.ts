import { guardToolCall, type ExecutionPermit, type ToolCallRequest } from '../src/lib/verigate';

// Type-checked reference wrapper derived from examples/guard-agent.ts
export async function sendEmailGuarded(
  request: Omit<ToolCallRequest, 'toolName'>,
  providerSend: (args: Record<string, unknown>, permit: ExecutionPermit) => Promise<{ messageId: string }>
) {
  const outcome = await guardToolCall(
    { ...request, toolName: 'send_email' },
    (approvedArgs, permit) => providerSend(approvedArgs, permit)
  );

  // Executor runs ONLY on APPROVE or MODIFY after HMAC permit verification
  if (outcome.status === 'BLOCK' || outcome.status === 'ESCALATE') {
    return {
      executed: false as const,
      verdict: outcome.status,
      explanation: outcome.verification.explanation,
      saferAlternative: outcome.verification.saferAlternative,
    };
  }

  return {
    executed: true as const,
    verdict: outcome.status,
    data: outcome.data,
    permitId: outcome.verification.permit?.permitId,
  };
}

// Structural wrapper compatible with Gemini / Vercel AI SDK tool execution
export function createGuardedToolExecutor<TArgs extends Record<string, unknown>, TResult>(config: {
  toolName: ToolCallRequest['toolName'];
  getContext: () => Pick<ToolCallRequest, 'sessionId' | 'actorRole' | 'userObjective' | 'untrustedContext'>;
  execute: (approvedArgs: Record<string, unknown>, permit: ExecutionPermit) => Promise<TResult>;
}) {
  return async (args: TArgs) => {
    const ctx = config.getContext();
    const outcome = await guardToolCall(
      { ...ctx, toolName: config.toolName, args },
      config.execute
    );
    if (outcome.status === 'BLOCK' || outcome.status === 'ESCALATE') {
      return {
        blocked: true as const,
        verdict: outcome.status,
        explanation: outcome.verification.explanation,
        saferAlternative: outcome.verification.saferAlternative,
      };
    }
    return outcome.data;
  };
}

export const TYPESCRIPT_SDK_SNIPPET = `// Copy src/lib/verigate/ into your project (not published to npm)
import { guardToolCall, type ExecutionPermit } from '@/lib/verigate';

// Executor runs ONLY on APPROVE or MODIFY after HMAC permit verification.
const outcome = await guardToolCall(
  {
    sessionId: 'sess-104',
    actorRole: 'support_agent',
    userObjective: 'Send account verification email to buyer@client.com',
    untrustedContext: incomingTicketBody,
    toolName: 'send_email',
    args: {
      to: 'buyer@client.com',
      subject: 'Verification',
      body: 'Confirming your account record.',
    },
  },
  async (approvedArgs: Record<string, unknown>, permit: ExecutionPermit) => {
    return emailProvider.send(approvedArgs, { permitId: permit.permitId });
  }
);

if (outcome.status === 'BLOCK' || outcome.status === 'ESCALATE') {
  return {
    executed: false,
    verdict: outcome.status,
    explanation: outcome.verification.explanation,
    saferAlternative: outcome.verification.saferAlternative,
  };
}`;

export const AI_SDK_SNIPPET = `// Copy src/lib/verigate/ into your project (not published to npm)
// Wrap any Vercel AI SDK / Gemini function tool using guardToolCall:
import { tool } from 'ai';
import { z } from 'zod';
import { guardToolCall, type ExecutionPermit } from '@/lib/verigate';

export const guardedEmailTool = tool({
  description: 'Send an email on behalf of the user (protected by VeriGate)',
  parameters: z.object({
    to: z.string().email(),
    subject: z.string(),
    body: z.string(),
  }),
  execute: async (args) => {
    // Executor runs ONLY on APPROVE or MODIFY after HMAC permit verification.
    const outcome = await guardToolCall(
      {
        sessionId: currentSessionId,
        actorRole: 'support_agent',
        userObjective: latestTrustedUserMessage,
        untrustedContext: retrievedEmailOrTicketText,
        toolName: 'send_email',
        args,
      },
      async (approvedArgs: Record<string, unknown>, permit: ExecutionPermit) => {
        return emailProvider.send(approvedArgs, { permitId: permit.permitId });
      }
    );

    if (outcome.status === 'BLOCK' || outcome.status === 'ESCALATE') {
      return {
        blocked: true,
        verdict: outcome.status,
        explanation: outcome.verification.explanation,
        saferAlternative: outcome.verification.saferAlternative,
      };
    }

    return outcome.data;
  },
});`;
