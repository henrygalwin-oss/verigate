import { verifyExecutionPermit } from './crypto';
import { verifyToolCall } from './engine';
import type { ExecutionPermit, ToolCallRequest, Verdict, VerificationResult, VerifyOptions } from './types';

export async function guardToolCall<T>(
  request: ToolCallRequest,
  executor: (approvedArgs: Record<string, unknown>, permit: ExecutionPermit) => Promise<T>,
  options?: VerifyOptions
): Promise<{ status: Verdict; data?: T; verification: VerificationResult }> {
  const verification = await verifyToolCall(request, options);

  if (verification.verdict !== 'APPROVE' && verification.verdict !== 'MODIFY') {
    return { status: verification.verdict, verification };
  }

  if (!verification.permit) {
    return {
      status: 'BLOCK',
      verification: {
        ...verification,
        verdict: 'BLOCK',
        explanation: `${verification.explanation} Missing execution permit; execution aborted.`,
      },
    };
  }

  const approvedArgs = structuredClone(verification.modifiedArgs ?? request.args);
  const permitCheck = verifyExecutionPermit(
    verification.permit,
    request.toolName,
    approvedArgs,
    { consume: true }
  );

  if (!permitCheck.valid) {
    return {
      status: 'BLOCK',
      verification: {
        ...verification,
        verdict: 'BLOCK',
        explanation: `Execution permit verification failed (${permitCheck.code}); tool execution aborted.`,
      },
    };
  }

  const data = await executor(approvedArgs, verification.permit);
  return {
    status: verification.verdict,
    data,
    verification,
  };
}
