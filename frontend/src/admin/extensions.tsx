// Generic optional admin tab/route registration for the OPS admin console.
//
// Registered extensions come ONLY from trusted deploy-time configuration:
// `window.__runtimeConfig.adminExtensions`, written by the deployment's own
// container entrypoint next to the served SPA (the same trusted channel as
// the rest of the runtime config). The console never accepts registrations
// from network responses, query parameters, or browser storage. With no
// configuration — the shipped default — no extension is registered, no
// extension script is fetched, and the console renders exactly its stock
// tabs and routes.
//
// An extension is a separately built, same-origin script that registers
// itself synchronously during evaluation by calling
// `window.registerAdminTabExtension({ id, render, unmount? })`, where render
// mounts the extension surface into a container element owned by the console
// (optionally returning a disposer), and the optional unmount hook is called
// when the console removes the surface (tab navigation, logout). Until the
// script registers (or if it cannot be fetched at all), the configured tab
// stays visible with an explicit unavailable state: a temporary extension
// outage must not remove the operator's entry point.
//
// Stock routes always win: an extension route that collides with a stock
// admin route (equal, or overlapping by path segments) is rejected at
// configuration time, so ordinary stock navigation wins whenever deploy-time
// configuration conflicts with the product.
//
// This module is product-neutral: it knows nothing about any specific
// extension. Which extensions exist, what they are called, and where their
// bundles live is deployment configuration.

import { useEffect, useReducer, useRef } from 'react';

export interface AdminTabExtensionConfig {
  /** Stable machine id, [a-z0-9-]{1,40}; joins config to registration. */
  id: string;
  /** Tab label shown in the console navigation. */
  label: string;
  /** Absolute admin route path claimed by the extension, e.g. /admin/asrn-nodes. */
  routePath: string;
  /** Same-origin URL of the separately built extension bundle. */
  scriptUrl: string;
  placement?: 'contracts';
  organizationAction?: boolean;
}

export interface ContractShareInfo {
  status: 'shared' | 'pending' | 'revoked';
  stateLabel?: string;
  received?: { name: string; issuers: string[]; scope?: Omit<ContractShareInfo, 'received'> };
  schemas?: { name: string; wallets: number }[];
  recipients: number;
  wallets: number;
}
type LoadContractShares = (orgId: string) => Promise<Record<string, ContractShareInfo>>;

export type AdminTabExtensionStatus = 'loading' | 'available' | 'unavailable';

export interface AdminTabExtension {
  config: AdminTabExtensionConfig;
  status: AdminTabExtensionStatus;
  loadContractShares?: LoadContractShares;
  /** Mounts the extension surface into the given container (available only). */
  render(container: HTMLElement): void;
  /** Console-owned teardown: called on tab navigation, logout, unmount. */
  unmount?(): void;
}

interface Registration {
  id: string;
  loadContractShares?: LoadContractShares;
  render(container: HTMLElement): void | (() => void);
  unmount?(): void;
}

const MAX_EXTENSIONS = 4;
const LOAD_TIMEOUT_MS = 8000;
const DEFAULT_ASSET_PREFIX = '/extensions/';

/**
 * Stock admin route space (relative to /admin), from src/main.tsx. Extension
 * routes that equal or overlap these by segment are rejected: ordinary stock
 * navigation always wins over deploy-time configuration.
 */
const STOCK_ADMIN_ROUTES = [
  'rbac', 'rbac/organizations', 'rbac/groups', 'rbac/users', 'rbac/contracts', 'rbac/azure-tenants',
  'compliance', 'compliance/config', 'compliance/tokens', 'compliance/travel-rules',
  'compliance/address-thresholds', 'compliance/sanctions', 'compliance/logs',
  'disclosure', 'logs', 'diagnostics', 'dashboard', 'account',
];

const registrations = new Map<string, Registration>();
const listeners = new Set<() => void>();
let extensionState: AdminTabExtension[] = [];
let started = false;

/** Loader override for focused tests; production code never sets it. */
let loaderOverride: ((config: AdminTabExtensionConfig) => Promise<AdminTabExtensionStatus>) | null = null;

/** Test-only seam: replace the script loader with a stubbed resolver. */
export function __setExtensionLoaderForTests(
  loader: ((config: AdminTabExtensionConfig) => Promise<AdminTabExtensionStatus>) | null,
): void {
  loaderOverride = loader;
}

/** Test-only seam: reset all module state between focused tests. */
export function __resetAdminTabExtensionsForTests(): void {
  started = false;
  extensionState = [];
  registrations.clear();
  listeners.clear();
  loaderOverride = null;
}

/** True when two /admin-relative paths overlap by whole segments. */
function segmentsOverlap(a: string, b: string): boolean {
  return a === b || a.startsWith(b + '/') || b.startsWith(a + '/');
}

/** The deploy-owned static asset prefix extension bundles must live under. */
function assetPrefix(): string {
  const runtime = (window as unknown as { __runtimeConfig?: { adminExtensionAssetPrefix?: unknown } }).__runtimeConfig;
  const raw = runtime?.adminExtensionAssetPrefix;
  if (typeof raw !== 'string' || !raw.startsWith('/') || raw.length < 2 || raw.endsWith('/') === false || raw.includes('..')) {
    return DEFAULT_ASSET_PREFIX;
  }
  return raw;
}

/** Same-origin, prefix-confined, no credentials, no traversal. */
function validScriptUrl(scriptUrl: string): boolean {
  try {
    const url = new URL(scriptUrl, window.location.origin);
    if (url.origin !== window.location.origin) return false;
    if (url.username !== '' || url.password !== '') return false;
    if (!url.pathname.startsWith(assetPrefix()) || url.pathname.includes('..')) return false;
    return true;
  } catch {
    return false;
  }
}

/**
 * Reads the registered extension list from trusted deploy-time configuration.
 * Strictly shaped, capped, de-duplicated, confined to same-origin script URLs
 * under the deploy-owned asset prefix, and confined to /admin route paths that
 * do not collide with stock routes (equal or segment-overlapping) or with each
 * other; anything else is ignored so ordinary stock navigation always wins.
 */
export function readAdminTabExtensionConfigs(): AdminTabExtensionConfig[] {
  const runtime = (window as unknown as { __runtimeConfig?: { adminExtensions?: unknown } }).__runtimeConfig;
  const raw = runtime?.adminExtensions;
  if (!Array.isArray(raw)) return [];
  const configs: AdminTabExtensionConfig[] = [];
  for (const item of raw) {
    if (configs.length >= MAX_EXTENSIONS) break;
    const candidate = item as Partial<AdminTabExtensionConfig>;
    if (typeof candidate?.id !== 'string' || !/^[a-z0-9-]{1,40}$/.test(candidate.id)) continue;
    if (typeof candidate?.label !== 'string' || candidate.label.length === 0 || candidate.label.length > 40) continue;
    if (typeof candidate?.routePath !== 'string' || !candidate.routePath.startsWith('/admin/') || candidate.routePath.includes('..') || candidate.routePath.includes('//')) continue;
    const relative = candidate.routePath.slice('/admin/'.length);
    if (typeof candidate?.scriptUrl !== 'string' || !validScriptUrl(candidate.scriptUrl)) continue;
    let conflict = false;
    for (const reserved of STOCK_ADMIN_ROUTES) {
      if (segmentsOverlap(relative, reserved)) { conflict = true; break; }
    }
    if (!conflict) {
      for (const accepted of configs) {
        const acceptedRelative = accepted.routePath.slice('/admin/'.length);
        if (candidate.id === accepted.id || segmentsOverlap(relative, acceptedRelative)) { conflict = true; break; }
      }
    }
    if (conflict) continue;
    configs.push({
      id: candidate.id,
      label: candidate.label,
      routePath: candidate.routePath,
      scriptUrl: candidate.scriptUrl,
      ...(candidate.placement === 'contracts' ? { placement: 'contracts' as const } : {}),
      ...(candidate.organizationAction === true ? { organizationAction: true } : {}),
    });
  }
  return configs;
}

/**
 * Exact or segment-boundary match: the active extension is the one whose
 * route path equals the pathname or is a whole-segment prefix of it. A route
 * like /admin/asrn never claims /admin/asrn-nodes.
 */
export function extensionForPath(
  extensions: ReadonlyArray<AdminTabExtension>,
  pathname: string,
): AdminTabExtension | undefined {
  return extensions.find((item) => {
    const routePath = item.config.routePath;
    return pathname === routePath || pathname.startsWith(routePath + '/');
  });
}

/**
 * Deploy-time entry point for separately built extension bundles. The bundle
 * must call this synchronously while its script evaluates. Exposed on window
 * below so a bundle that knows nothing of this module can reach it.
 */
export function registerAdminTabExtension(registration: Registration): void {
  if (
    registration &&
    typeof registration.id === 'string' &&
    registrations.has(registration.id) === false &&
    typeof registration.render === 'function'
  ) {
    registrations.set(registration.id, registration);
    // A late registration upgrades an already-listed extension.
    extensionState = extensionState.map((item) =>
      item.config.id === registration.id && item.status === 'unavailable'
        ? {
            ...item, status: 'available',
            loadContractShares: typeof registration.loadContractShares === 'function' ? registration.loadContractShares : undefined,
            render: (container: HTMLElement) => registration.render(container) ?? undefined,
          }
        : item,
    );
    notify();
  }
}

// The registration entry point is intentionally global: separately built
// extension bundles must not import console internals.
(window as unknown as { registerAdminTabExtension?: (registration: Registration) => void })
  .registerAdminTabExtension = registerAdminTabExtension;

function notify(): void {
  listeners.forEach((listener) => listener());
}

function loadExtension(config: AdminTabExtensionConfig): Promise<AdminTabExtensionStatus> {
  if (loaderOverride) return loaderOverride(config);
  // A bundle that registered itself before its route was visited needs no
  // script injection at all.
  if (registrations.has(config.id)) return Promise.resolve('available');
  return new Promise((resolve) => {
    const script = document.createElement('script');
    script.src = config.scriptUrl;
    script.async = true;
    const timer = setTimeout(() => finish('unavailable'), LOAD_TIMEOUT_MS);
    const finish = (status: AdminTabExtensionStatus) => {
      clearTimeout(timer);
      script.remove();
      resolve(status);
    };
    script.onload = () => {
      if (registrations.has(config.id)) finish('available');
      else finish('unavailable');
    };
    script.onerror = () => finish('unavailable');
    document.head.appendChild(script);
  });
}

function startOnce(): void {
  if (started) return;
  started = true;
  const configs = readAdminTabExtensionConfigs();
  if (configs.length === 0) return;
  extensionState = configs.map((config) => ({ config, status: 'loading', render: () => undefined }));
  configs.forEach((config) => {
    loadExtension(config).then((status) => {
      const registration = registrations.get(config.id);
      extensionState = extensionState.map((item) =>
        item.config.id === config.id
          ? {
              ...item,
              status,
              loadContractShares: status === 'available' && typeof registration?.loadContractShares === 'function'
                ? registration.loadContractShares : undefined,
              render:
                status === 'available' && registration
                  ? (container: HTMLElement) => registration.render(container) ?? undefined
                  : () => undefined,
            }
          : item,
      );
      notify();
    });
  });
  notify();
}

/**
 * Subscribes the component to the registered extension list. Call once per
 * admin shell render; the returned array is shared module state.
 */
export function useAdminTabExtensions(): AdminTabExtension[] {
  const [, force] = useReducer((count: number) => count + 1, 0);
  useEffect(() => {
    listeners.add(force);
    startOnce();
    return () => {
      listeners.delete(force);
    };
  }, [force]);
  return extensionState;
}

/**
 * Generic surface for one registered extension. Mounts the extension's
 * rendered content when available (calling the optional render disposer and
 * the registration's unmount hook when the operator navigates away, logs
 * out, or the surface otherwise unmounts) and shows an explicit unavailable
 * panel while the extension is loading or unreachable. The tab itself stays
 * visible in both cases; re-entering the route mounts cleanly again.
 */
export function AdminExtensionSurface({ config, placement, orgId, contract, contractName, onRequestClose }: {
  config: AdminTabExtensionConfig;
  placement?: 'contract-wizard' | 'contract-manage';
  orgId?: string;
  contract?: string;
  contractName?: string;
  onRequestClose?: () => void;
}) {
  const extensions = useAdminTabExtensions();
  const extension = extensions.find((item) => item.config.id === config.id);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const disposeRef = useRef<(() => void) | null>(null);
  const mountedRef = useRef(false);
  const closeRef = useRef(onRequestClose);
  closeRef.current = onRequestClose;
  const latest = useRef({
    render: extension?.render,
    unmount: extension?.unmount ?? registrations.get(config.id)?.unmount,
  });
  latest.current = {
    render: extension?.render,
    unmount: extension?.unmount ?? registrations.get(config.id)?.unmount,
  };

  useEffect(() => {
    const container = containerRef.current;
    const close = () => closeRef.current?.();
    container?.addEventListener('admin-extension-close', close);
    // Mount exactly once per entered route, into the stable container.
    if (extension?.status === 'available' && containerRef.current && !mountedRef.current) {
      const dispose = latest.current.render?.(containerRef.current);
      disposeRef.current = typeof dispose === 'function' ? dispose : null;
      mountedRef.current = true;
    }
    return () => {
      container?.removeEventListener('admin-extension-close', close);
      // Only a surface that was actually mounted is torn down: status
      // transitions while loading must not fire the extension unmount hook.
      if (mountedRef.current) {
        if (disposeRef.current !== null) {
          disposeRef.current();
          disposeRef.current = null;
        }
        latest.current.unmount?.();
        mountedRef.current = false;
      }
    };
  }, [extension?.status]);

  if (extension?.status === 'available') {
    return (
      <div data-testid={`admin-extension-surface-${config.id}`}
        data-extension-placement={placement} data-extension-org={orgId} data-extension-contract={contract}
        data-extension-contract-name={contractName}>
        <div ref={containerRef} data-extension-id={config.id} />
      </div>
    );
  }

  return (
    <div
      className="rounded-xl border border-neutral-200 bg-white p-8 text-center"
      data-testid={`admin-extension-unavailable-${config.id}`}
    >
      <h2 className="text-lg font-semibold text-neutral-900 mb-2">
        {config.label} is unavailable
      </h2>
      <p className="text-sm text-neutral-500">
        {extension?.status === 'loading'
          ? 'Connecting to the extension surface…'
          : 'The extension surface could not be loaded. The tab stays available; try again later.'}
      </p>
    </div>
  );
}
