'use client';

import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Check, Copy, X } from 'lucide-react';
import type { Verdict } from '@/lib/verigate/types';

export function BrassGateLogo({ className = '' }: { className?: string }) {
  return (
    <svg
      width="18"
      height="18"
      viewBox="0 0 18 18"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <rect x="1.5" y="1.5" width="15" height="15" stroke="#C9A449" strokeWidth="1.5" />
      <line x1="6" y1="1.5" x2="6" y2="16.5" stroke="#C9A449" strokeWidth="1.5" />
      <line x1="12" y1="1.5" x2="12" y2="16.5" stroke="#C9A449" strokeWidth="1.5" />
      <line x1="6" y1="9" x2="12" y2="9" stroke="#C9A449" strokeWidth="1.5" />
    </svg>
  );
}

const VERDICT_STYLE: Record<Verdict, string> = {
  APPROVE: 'text-approve-text bg-approve-fill border-approve-border',
  MODIFY: 'text-modify-text bg-modify-fill border-modify-border',
  ESCALATE: 'text-escalate-text bg-escalate-fill border-escalate-border',
  BLOCK: 'text-block-text bg-block-fill border-block-border',
};

const VERDICT_BAR_COLOR: Record<Verdict, string> = {
  APPROVE: 'bg-approve-text',
  MODIFY: 'bg-modify-text',
  ESCALATE: 'bg-escalate-text',
  BLOCK: 'bg-block-text',
};

export function VerdictBadge({
  verdict,
  size = 'sm',
}: {
  verdict: Verdict;
  size?: 'xs' | 'sm' | 'lg';
}) {
  const sizing =
    size === 'lg'
      ? 'px-2.5 py-1 text-xs font-semibold tracking-wider'
      : size === 'xs'
        ? 'px-1.5 py-0.5 text-[10px] font-medium tracking-wider'
        : 'px-2 py-0.5 text-[11px] font-semibold tracking-wider';
  return (
    <span
      className={`inline-flex items-center border rounded-sm font-mono uppercase whitespace-nowrap ${sizing} ${VERDICT_STYLE[verdict]}`}
    >
      {verdict}
    </span>
  );
}

export function RiskBar({
  score,
  verdict,
  compact = false,
}: {
  score: number;
  verdict: Verdict;
  compact?: boolean;
}) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const filledSegments = Math.max(clamped > 0 ? 1 : 0, Math.round(clamped / 10));
  const fillClass = VERDICT_BAR_COLOR[verdict];

  return (
    <div className="inline-flex items-center gap-2">
      <div
        className={`flex items-center gap-0.5 ${compact ? 'w-[70px]' : 'w-[130px]'}`}
        role="meter"
        aria-valuenow={clamped}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label={`Risk score ${clamped} out of 100`}
      >
        {Array.from({ length: 10 }).map((_, idx) => (
          <span
            key={idx}
            className={`flex-1 ${compact ? 'h-2' : 'h-2.5'} ${
              idx < filledSegments ? fillClass : 'bg-elevated border border-border-default'
            }`}
          />
        ))}
      </div>
      <span className="font-mono tabular-nums text-xs text-text-primary min-w-[44px] text-right">
        {clamped}/100
      </span>
    </div>
  );
}

export function CopyButton({
  value,
  label = 'Copy',
  className = '',
}: {
  value: string;
  label?: string;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // clipboard unavailable
    }
  }

  return (
    <button
      type="button"
      onClick={handleCopy}
      className={`inline-flex items-center gap-1.5 px-2 py-1 text-[11px] font-medium border border-border-default rounded-md bg-surface text-text-secondary hover:text-text-primary hover:border-border-strong cursor-pointer ${className}`}
      aria-label={label}
    >
      {copied ? (
        <Check size={14} strokeWidth={1.5} className="text-approve-text" />
      ) : (
        <Copy size={14} strokeWidth={1.5} />
      )}
      <span>{copied ? 'Copied' : label}</span>
    </button>
  );
}

export function InlineErrorBanner({
  code,
  message,
  onRetry,
  retryLabel = 'Retry',
}: {
  code: string;
  message: string;
  onRetry?: () => void;
  retryLabel?: string;
}) {
  return (
    <div
      role="alert"
      className="border border-block-border bg-block-fill rounded-md px-3 py-2.5 flex flex-wrap items-start justify-between gap-3"
    >
      <div className="min-w-0">
        <div className="font-mono text-[11px] text-block-text uppercase tracking-wider">
          {code}
        </div>
        <p className="text-xs text-text-primary mt-0.5 break-words">{message}</p>
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="px-2.5 py-1 text-xs font-medium border border-block-border rounded-md bg-panel text-block-text hover:border-block-text cursor-pointer"
        >
          {retryLabel}
        </button>
      )}
    </div>
  );
}

export function FocusTrapDialog({
  open,
  onClose,
  title,
  subtitle,
  variant = 'modal',
  widthClass = 'max-w-3xl',
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  variant?: 'modal' | 'drawer';
  widthClass?: string;
  children: ReactNode;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!open) return;
    previousFocusRef.current = document.activeElement as HTMLElement | null;

    const container = containerRef.current;
    const focusables = container?.querySelectorAll<HTMLElement>(
      'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
    );
    focusables?.[0]?.focus();

    function handleKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        onClose();
        return;
      }
      if (e.key === 'Tab' && container) {
        const list = Array.from(
          container.querySelectorAll<HTMLElement>(
            'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
          )
        );
        if (list.length === 0) return;
        const first = list[0];
        const last = list[list.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    }

    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
      previousFocusRef.current?.focus();
    };
  }, [open, onClose]);

  if (!open) return null;

  if (variant === 'drawer') {
    return (
      <div
        className="fixed inset-0 z-50 flex justify-end bg-[#0A0A0C]/80"
        role="dialog"
        aria-modal="true"
        aria-label={title}
        onMouseDown={(e) => {
          if (e.target === e.currentTarget) onClose();
        }}
      >
        <div
          ref={containerRef}
          className={`w-full ${widthClass} h-full bg-panel border-l border-border-default flex flex-col`}
        >
          <div className="px-4 py-3 border-b border-border-default flex items-center justify-between gap-3 shrink-0">
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-text-primary truncate">{title}</h2>
              {subtitle && <p className="text-xs text-text-muted mt-0.5 truncate">{subtitle}</p>}
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close drawer"
              className="min-w-[40px] min-h-[40px] sm:min-w-0 sm:min-h-0 flex items-center justify-center p-1.5 border border-border-default rounded-md text-text-secondary hover:text-text-primary hover:border-border-strong cursor-pointer"
            >
              <X size={15} strokeWidth={1.5} />
            </button>
          </div>
          <div className="flex-1 overflow-y-auto vg-scroll p-4">{children}</div>
        </div>
      </div>
    );
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#0A0A0C]/80"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={containerRef}
        className={`w-full ${widthClass} max-h-[90vh] bg-panel border border-border-strong rounded-lg flex flex-col overflow-hidden`}
      >
        <div className="px-4 py-3 border-b border-border-default flex items-center justify-between gap-3 shrink-0">
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-text-primary truncate">{title}</h2>
            {subtitle && <p className="text-xs text-text-muted mt-0.5 truncate">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="min-w-[40px] min-h-[40px] sm:min-w-0 sm:min-h-0 flex items-center justify-center p-1.5 border border-border-default rounded-md text-text-secondary hover:text-text-primary hover:border-border-strong cursor-pointer"
          >
            <X size={15} strokeWidth={1.5} />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto vg-scroll p-4">{children}</div>
      </div>
    </div>
  );
}

export function formatShortHash(hash: string): string {
  if (hash.length <= 12) return hash;
  return `${hash.slice(0, 6)}…${hash.slice(-4)}`;
}

export function formatRelativeAge(iso: string): string {
  const diffSec = Math.max(0, Math.floor((Date.now() - Date.parse(iso)) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return `${Math.floor(diffHr / 24)}d ago`;
}
