'use client';

import { VeriGateStoreProvider, useVeriGateStore } from '@/lib/verigate-client/store';
import { AppShell } from './AppShell';
import { ApprovalQueueView } from './ApprovalQueueView';
import { AuditLedgerView } from './AuditLedgerView';
import { BenchmarkLabView } from './BenchmarkLabView';
import { InterceptionView } from './InterceptionView';
import { PolicyStudioView } from './PolicyStudioView';

function ActiveViewRouter() {
  const { state } = useVeriGateStore();

  if (state.activeView === 'approvals') return <ApprovalQueueView />;
  if (state.activeView === 'policies') return <PolicyStudioView />;
  if (state.activeView === 'audit') return <AuditLedgerView />;
  if (state.activeView === 'benchmark') return <BenchmarkLabView />;
  return <InterceptionView />;
}

export function VeriGateApp() {
  return (
    <VeriGateStoreProvider>
      <AppShell>
        <ActiveViewRouter />
      </AppShell>
    </VeriGateStoreProvider>
  );
}
