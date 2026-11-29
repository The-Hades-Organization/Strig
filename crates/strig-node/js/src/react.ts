'use client';
// React bindings for the real-time PermissionClient: `StrigProvider`, `useCan`, `<Can>` and `useStrigStatus`.
// React 18 and 19. React is a static import on purpose (see README): the app's bundler must resolve its own copy.
import { createContext, createElement, Fragment, useContext, useEffect, useMemo, useState, useSyncExternalStore } from 'react';
import type { ReactNode } from 'react';
import type { PermissionClient } from './client.js';
import { bridgeFor, DISCONNECTED } from './client-bridge.js';
import type { ClientBridge, StrigStatus } from './client-bridge.js';
import type { PermissionArg, Strig } from './index.js';
import type { Resource } from './protocol.js';

export type { StrigStatus } from './client-bridge.js';

const Context = createContext<ClientBridge<any> | undefined>(undefined);

const noopSubscribe = (): (() => void) => () => {};
const alwaysDisconnected = (): StrigStatus => DISCONNECTED;
const alwaysDenied = (): boolean => false;

/** Props of `StrigProvider`. */
export interface StrigProviderProps<P extends string = string> {
  /** The client whose capabilities the hooks and `<Can>` read. */
  client: PermissionClient<P>;
  /** Open the stream on mount and close it on unmount. Default `true`; never connects on the server. */
  connect?: boolean;
  /** The tree that can use the hooks. */
  children?: ReactNode;
}

/**
 * Makes `client` available to `useCan`, `<Can>` and `useStrigStatus`, and connects it while mounted. Without a
 * provider above them, every check denies.
 *
 * @example
 * ```tsx
 * import { Can, StrigProvider, useCan } from '@the-hades-organization/strig/react';
 *
 * const project = scopeFromString('project:p1/org:acme');
 *
 * function Toolbar() {
 *   const canEdit = useCan('project.edit', project);
 *   return canEdit ? <button>Edit</button> : null;
 * }
 *
 * export const App = () => (
 *   <StrigProvider client={client}>
 *     <Toolbar />
 *     <Can permission="project.delete" resource={project} fallback={null}>
 *       <button>Delete</button>
 *     </Can>
 *   </StrigProvider>
 * );
 * ```
 */
export function StrigProvider<P extends string = string>({ client, connect = true, children }: StrigProviderProps<P>): ReactNode {
  const bridge = useMemo(() => bridgeFor(client), [client]);
  useEffect(() => (connect ? bridge.retain() : undefined), [bridge, connect]);
  return createElement(Context.Provider, { value: bridge }, children);
}

/**
 * Re-renders when capabilities change. Denies without a provider, without a connection, without a decision and on the server.
 * Pass a stable `resource` or accept one extra read per render; the answer is a boolean, so it never loops.
 */
export function useCan<P extends string = string>(permission: PermissionArg<P>, resource: Resource): boolean {
  const bridge = useContext(Context);
  return useSyncExternalStore(
    bridge ? bridge.subscribe : noopSubscribe,
    bridge ? () => bridge.can(permission, resource) : alwaysDenied,
    alwaysDenied,
  );
}

/** Connection state: `connected`, `resyncing`, `behind` (a required revision not reached yet) and the last `error`. */
export function useStrigStatus(): StrigStatus {
  const bridge = useContext(Context);
  return useSyncExternalStore(
    bridge ? bridge.subscribe : noopSubscribe,
    bridge ? () => bridge.getStatus() : alwaysDisconnected,
    alwaysDisconnected,
  );
}

/** Returns `requireRevision(revision)`: after a write, deny until the capabilities reach the write's revision. */
export function useRequireRevision(): (revision: string) => void {
  const bridge = useContext(Context);
  return useMemo(() => (revision: string) => bridge?.requireRevision(revision), [bridge]);
}

/** Props of `<Can>`. */
export interface CanProps<P extends string = string> {
  /** Permission to check. */
  permission: PermissionArg<P>;
  /** Resource to check on. */
  resource: Resource;
  /** Rendered when access is not allowed (including while there is no decision). */
  fallback?: ReactNode;
  /** Rendered when access is allowed. */
  children?: ReactNode;
}

/** Renders `children` on an allow and `fallback` otherwise. */
export function Can<P extends string = string>({ permission, resource, fallback = null, children }: CanProps<P>): ReactNode {
  const allowed = useCan<P>(permission, resource);
  return createElement(Fragment, null, allowed ? children : fallback);
}

/** State of the local engine: `loading` until `load()` resolves, `error` when it fails. Both deny. */
export type StrigEngineState =
  | { readonly status: 'loading'; readonly strig: undefined; readonly error: undefined }
  | { readonly status: 'ready'; readonly strig: Strig; readonly error: undefined }
  | { readonly status: 'error'; readonly strig: undefined; readonly error: Error };

const LOADING: StrigEngineState = Object.freeze({ status: 'loading', strig: undefined, error: undefined });

const EngineContext = createContext<StrigEngineState>(LOADING);

/** Props of `StrigEngineProvider`. */
export interface StrigEngineProviderProps<P extends string = string> {
  /**
   * Builds the client once the engine is loaded, for example `new PermissionClient({ strig, engine: new strig.Engine(spec), ... })`.
   * Called in the browser only, after the engine is ready. Keep it stable (or accept a new client when it changes).
   */
  create: (strig: Strig) => PermissionClient<P>;
  /** Overrides the loader. The default loads the browser entry of this package. Used for tests and custom setups. */
  load?: () => Promise<Strig>;
  /** Passed to `load({ wasm })` by the default loader: a URL, `Response`, bytes or `WebAssembly.Module`. */
  wasm?: string | URL | Response | BufferSource | WebAssembly.Module;
  /** Open the stream once ready. Default `true`; never connects on the server. */
  connect?: boolean;
  /** Rendered at once, before and after the engine loads. */
  children?: ReactNode;
}

async function defaultLoad(wasm: StrigEngineProviderProps['wasm']): Promise<Strig> {
  const browser = await import('./browser.js');
  return browser.load(wasm === undefined ? {} : { wasm });
}

/**
 * Loads the WebAssembly engine on the client, then provides the client `create` returns to `useCan`, `<Can>` and
 * `useStrigStatus`. The server render and the first client render are identical (engine `loading`, every check denies),
 * so hydration never diverges. A failed load keeps denying and shows in `useStrigEngine`.
 */
export function StrigEngineProvider<P extends string = string>({ create, load, wasm, connect = true, children }: StrigEngineProviderProps<P>): ReactNode {
  const [state, setState] = useState<StrigEngineState>(LOADING);
  useEffect(() => {
    let active = true;
    (load ? load() : defaultLoad(wasm)).then(
      (strig) => active && setState({ status: 'ready', strig, error: undefined }),
      (error: unknown) => active && setState({ status: 'error', strig: undefined, error: error instanceof Error ? error : new Error(String(error)) }),
    );
    return () => {
      active = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- the loader and source are read once; changing them later does not reload the engine
  }, []);
  const client = useMemo(() => {
    if (state.status !== 'ready') return undefined;
    try {
      return create(state.strig);
    } catch {
      return undefined;
    }
  }, [state, create]);
  const inner = client ? createElement(StrigProvider, { client: client as unknown as PermissionClient<string>, connect }, children) : children;
  return createElement(EngineContext.Provider, { value: state }, inner);
}

/** State of the local engine. Without a `StrigEngineProvider` it stays `loading`. */
export function useStrigEngine(): StrigEngineState {
  return useContext(EngineContext);
}

/** Answer of `useCanState`. */
export interface CanState {
  /** `true` only when `ready` and the engine allowed. */
  allowed: boolean;
  /** A final answer exists: capabilities are in, or the engine failed to load (then `allowed` is `false` for good). `false` while loading. */
  ready: boolean;
}

/** Like `useCan`, plus whether the answer is final, so the UI can show "loading" instead of flashing "denied". */
export function useCanState<P extends string = string>(permission: PermissionArg<P>, resource: Resource): CanState {
  const bridge = useContext(Context);
  const engine = useContext(EngineContext);
  const allowed = useCan<P>(permission, resource);
  const connected = useSyncExternalStore(
    bridge ? bridge.subscribe : noopSubscribe,
    bridge ? () => bridge.getStatus().connected : alwaysDenied,
    alwaysDenied,
  );
  const ready = connected || engine.status === 'error';
  return useMemo(() => ({ allowed: ready && allowed, ready }), [allowed, ready]);
}
