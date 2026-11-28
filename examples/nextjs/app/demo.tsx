'use client';
import { StrigEngineProvider, useCanState, useStrigEngine } from '@the-hades-organization/strig/react';
import type { ReactNode } from 'react';
import { createClient, project } from '../lib/strig';

function Panel() {
  const { allowed, ready } = useCanState('project.view', project);
  const engine = useStrigEngine();
  return (
    <p id="panel">
      engine: {engine.status} · {!ready ? 'loading…' : allowed ? 'view allowed' : 'view denied'}
    </p>
  );
}

export function Demo({ children }: { children?: ReactNode }) {
  return (
    <StrigEngineProvider create={createClient}>
      <Panel />
      {children}
    </StrigEngineProvider>
  );
}
