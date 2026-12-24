'use client';

import { useState } from 'react';
import { Code2, ShieldCheck } from 'lucide-react';
import { AI_SDK_SNIPPET, TYPESCRIPT_SDK_SNIPPET } from '../../../examples/sdk-snippets';
import { CopyButton, FocusTrapDialog } from './primitives';

export function SdkModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [tab, setTab] = useState<'ts' | 'ai'>('ts');
  const activeCode = tab === 'ts' ? TYPESCRIPT_SDK_SNIPPET : AI_SDK_SNIPPET;

  return (
    <FocusTrapDialog
      open={open}
      onClose={onClose}
      title="Drop-In Verification SDK"
      subtitle="Framework-free pre-execution guard derived from examples/guard-agent.ts"
      variant="modal"
      widthClass="max-w-3xl"
    >
      <div className="space-y-4">
        <div className="border border-border-default bg-surface rounded-md px-3 py-2.5 flex items-start gap-2.5">
          <ShieldCheck size={15} strokeWidth={1.5} className="text-approve-text shrink-0 mt-0.5" />
          <div className="text-xs text-text-secondary leading-relaxed">
            <span className="text-text-primary font-medium">Local source SDK (not published to npm):</span>{' '}
            copy <code className="font-mono text-text-primary">src/lib/verigate/</code> into your project. It has zero Next.js or React imports. Your executor callback runs{' '}
            <span className="text-text-primary font-medium">only</span> on{' '}
            <code className="font-mono text-approve-text">APPROVE</code> or{' '}
            <code className="font-mono text-modify-text">MODIFY</code> after single-use HMAC-SHA256 permit verification passes.
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-default pb-2">
          <div className="flex items-center gap-1" role="tablist" aria-label="SDK integration examples">
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'ts'}
              onClick={() => setTab('ts')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border cursor-pointer ${
                tab === 'ts'
                  ? 'bg-elevated text-text-primary border-border-strong'
                  : 'bg-transparent text-text-secondary border-transparent hover:text-text-primary'
              }`}
            >
              <Code2 size={14} strokeWidth={1.5} />
              <span>TypeScript</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'ai'}
              onClick={() => setTab('ai')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border cursor-pointer ${
                tab === 'ai'
                  ? 'bg-elevated text-text-primary border-border-strong'
                  : 'bg-transparent text-text-secondary border-transparent hover:text-text-primary'
              }`}
            >
              <Code2 size={14} strokeWidth={1.5} />
              <span>Gemini / Vercel AI SDK</span>
            </button>
          </div>
          <CopyButton value={activeCode} label="Copy snippet" />
        </div>

        <pre className="bg-canvas border border-border-default rounded-md p-3.5 overflow-x-auto vg-scroll font-mono text-[12px] leading-relaxed text-text-primary">
          <code>{activeCode}</code>
        </pre>

        <div className="text-[11px] font-mono text-text-muted flex flex-wrap items-center justify-between gap-2 border-t border-border-subtle pt-3">
          <span>
            Signature: guardToolCall&lt;T&gt;(request, executor, options?)
          </span>
          <span>Source: src/lib/verigate/sdk.ts &amp; examples/sdk-snippets.ts</span>
        </div>
      </div>
    </FocusTrapDialog>
  );
}
