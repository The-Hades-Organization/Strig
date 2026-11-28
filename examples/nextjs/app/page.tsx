import { Can } from '@the-hades-organization/strig/react';
import { project } from '../lib/strig';
import { Demo } from './demo';

// A Server Component: it renders on the server and never loads the engine. `Can` and the provider are client code;
// the package marks `dist/react.js` with 'use client', so importing `Can` here is allowed.
export default function Page() {
  return (
    <main>
      <h1>Strig in Next.js</h1>
      <Demo>
        <Can permission="project.view" resource={project} fallback={<span id="gate">hidden</span>}>
          <span id="gate">shown</span>
        </Can>
      </Demo>
    </main>
  );
}
