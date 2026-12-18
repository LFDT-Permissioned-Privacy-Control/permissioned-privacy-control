import { AdminExtensionSurface } from '@/admin/AdminExtensionSurface';
// Focused checks for the optional admin tab/route registration seam:
// absent, installed, unavailable, direct-link (authorized) and unauthorized.
// Fixture data only — synthetic org, node and token values.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { evaluateExtensionScript } from '@/test/adminExtensionScript';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Routes, Route, useNavigate } from 'react-router-dom';
import { http, HttpResponse } from 'msw';
import { server } from '@/test/mocks/server';
import { AuthProvider } from '@/contexts/AuthContext';
import { RequireAuth } from '@/components/auth/RequireAuth';
import { RequireAdmin } from '@/components/auth/RequireAdmin';
import AdminApp from '@/App';
import {
  extensionForPath,
  readAdminTabExtensionConfigs,
  __resetAdminTabExtensionsForTests,
} from '../extensions';

const ORG_ID = '11111111-2222-4333-8444-555555555555';
const NODE_ID = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
const FIXTURE_ID = 'fixture-tab';
const FIXTURE_CONFIG = {
  id: FIXTURE_ID,
  label: 'Fixture Tab',
  routePath: '/admin/reports-daily',
  scriptUrl: '/extensions/fixture.js',
};

function seedAdminSession(): void {
  const payload = { sub: 'did:privado:fixture-admin', exp: Math.floor((Date.now() + 3_600_000) / 1000) };
  sessionStorage.setItem(
    'privacy_proxy_auth',
    JSON.stringify({
      accessToken: `header.${btoa(JSON.stringify(payload))}.signature`,
      refreshToken: 'fixture-refresh',
      expiresAt: Date.now() + 3_600_000,
    }),
  );
}

function mockAdminStatus(admin: boolean): void {
  server.use(
    http.get('*/api/v1/me/admin-status', () =>
      HttpResponse.json({
        is_admin: admin,
        admin_org_ids: admin ? [ORG_ID] : [],
        is_readonly_admin: false,
        readonly_admin_org_ids: [],
      }),
    ),
  );
}

function extensionScriptsInjected(): number {
  return document.querySelectorAll('script[src*="/extensions/"]').length;
}

/** Test-only navigation controls mirroring what stock tab clicks do. */
function TestGoto() {
  const navigate = useNavigate();
  return (
    <div>
      <button data-testid="goto-rbac" onClick={() => navigate('/admin/rbac')} />
      <button data-testid="goto-reports" onClick={() => navigate('/admin/reports-daily')} />
    </div>
  );
}

function renderAdminAt(path: string) {
  return render(
    <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }} initialEntries={[path]}>
      <AuthProvider>
        <Routes>
          <Route
            path="/admin"
            element={(
              <RequireAuth>
                <RequireAdmin>
                  <div>
                    <TestGoto />
                    <AdminApp />
                  </div>
                </RequireAdmin>
              </RequireAuth>
            )}
          >
            <Route index element={<div data-testid="stock-landing">stock landing</div>} />
            <Route path="rbac" element={<div data-testid="stock-rbac">stock rbac</div>} />
            <Route
              path="reports-daily"
              element={<AdminExtensionSurface config={FIXTURE_CONFIG} />}
            />
          </Route>
          <Route path="/login" element={<div data-testid="login-redirect">login</div>} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}

describe('optional admin tab/route registration seam', () => {
  beforeEach(() => {
    __resetAdminTabExtensionsForTests();
    sessionStorage.clear();
    seedAdminSession();
    mockAdminStatus(true);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    __resetAdminTabExtensionsForTests();
  });

  it('absent: with no deploy-time registration the console renders stock tabs only and fetches no extension script', async () => {
    expect(readAdminTabExtensionConfigs()).toEqual([]);
    renderAdminAt('/admin');
    await screen.findByTestId('nav-rbac');
    expect(window.registerAdminTabExtension).toBeUndefined();
    expect(screen.getByTestId('nav-diagnostics')).toBeInTheDocument();
    expect(screen.queryByTestId('nav-extension-fixture-tab')).not.toBeInTheDocument();
    expect(screen.queryByTestId('admin-extension-surface-fixture-tab')).not.toBeInTheDocument();
    expect(extensionScriptsInjected()).toBe(0);
  });

  it('reads the stock image runtime strings and ignores malformed JSON', () => {
    const config = { ...FIXTURE_CONFIG, scriptUrl: '/plugins/reports.js' };
    vi.stubGlobal('__runtimeConfig', {
      VITE_ADMIN_EXTENSION_ASSET_PREFIX: '/plugins/',
      VITE_ADMIN_EXTENSIONS: JSON.stringify([config]),
    });
    expect(readAdminTabExtensionConfigs()).toEqual([config]);
    vi.stubGlobal('__runtimeConfig', { VITE_ADMIN_EXTENSIONS: '{' });
    expect(readAdminTabExtensionConfigs()).toEqual([]);
  });

  it('accepts a registration only from the script loaded for that id', async () => {
    const other = { id: 'other', label: 'Other', routePath: '/admin/other', scriptUrl: '/extensions/other.js' };
    vi.stubGlobal('__runtimeConfig', { adminExtensions: [other, FIXTURE_CONFIG] });
    renderAdminAt(FIXTURE_CONFIG.routePath);
    expect(await screen.findByTestId('nav-extension-fixture-tab')).toBeInTheDocument();
    const ignored = { id: FIXTURE_ID, render: vi.fn() };
    await evaluateExtensionScript(other.scriptUrl, () => window.registerAdminTabExtension!(ignored));
    window.registerAdminTabExtension!(ignored);
    await evaluateExtensionScript(FIXTURE_CONFIG.scriptUrl, () => window.registerAdminTabExtension!({
      id: FIXTURE_ID,
      render: container => { container.textContent = 'Configured script registered'; },
    }));
    expect(await screen.findByText('Configured script registered')).toBeInTheDocument();
    expect(ignored.render).not.toHaveBeenCalled();
  });

  it('strict config: malformed, non-admin, absolute-URL and duplicate entries are ignored', () => {
    vi.stubGlobal('__runtimeConfig', {
      adminExtensions: [
        { id: 'ok-1', label: 'One', routePath: '/admin/one', scriptUrl: '/extensions/one.js' },
        { id: 'BAD_UPPER', label: 'bad id', routePath: '/admin/bad', scriptUrl: '/extensions/bad.js' },
        { id: 'bad-path', label: 'escapes admin', routePath: '/public/x', scriptUrl: '/extensions/x.js' },
        { id: 'bad-traverse', label: 'traverse', routePath: '/admin/../secret', scriptUrl: '/extensions/x.js' },
        { id: 'bad-url', label: 'absolute url', routePath: '/admin/abs', scriptUrl: 'https://elsewhere.example/ext.js' },
        { id: 'ok-1', label: 'duplicate', routePath: '/admin/one', scriptUrl: '/extensions/one.js' },
        { id: 'ok-2', label: 'Two', routePath: '/admin/two', scriptUrl: '/extensions/two.js' },
      ],
    });
    const configs = readAdminTabExtensionConfigs();
    expect(configs.map((item) => item.id)).toEqual(['ok-1', 'ok-2']);
  });

  it('installed: an eligible admin sees the registered tab and its mounted surface, after its bundle registers during evaluation', async () => {
    vi.stubGlobal('__runtimeConfig', { adminExtensions: [FIXTURE_CONFIG] });
    const register = () => window.registerAdminTabExtension!({
      id: FIXTURE_ID,
      render: (container) => {
        container.innerHTML = `<div data-testid="fixture-extension-content">fixture surface for ${NODE_ID}</div>`;
      },
    });
    renderAdminAt('/admin/reports-daily');
    await evaluateExtensionScript(FIXTURE_CONFIG.scriptUrl, register);
    expect(await screen.findByTestId('nav-extension-fixture-tab')).toBeInTheDocument();
    expect(await screen.findByTestId('fixture-extension-content')).toHaveTextContent(NODE_ID);
    expect(screen.getByTestId('admin-extension-surface-fixture-tab')).toBeInTheDocument();
    expect(extensionScriptsInjected()).toBe(0);
  });

  it('unavailable: a temporary outage keeps the installed tab visible with an explicit unavailable state', async () => {
    vi.stubGlobal('__runtimeConfig', { adminExtensions: [FIXTURE_CONFIG] });
    renderAdminAt('/admin/reports-daily');
    await evaluateExtensionScript(FIXTURE_CONFIG.scriptUrl);
    expect(await screen.findByTestId('nav-extension-fixture-tab')).toBeInTheDocument();
    expect(await screen.findByTestId('admin-extension-unavailable-fixture-tab')).toBeInTheDocument();
    expect(screen.queryByTestId('admin-extension-surface-fixture-tab')).not.toBeInTheDocument();
    expect(extensionScriptsInjected()).toBe(0);
  });

  it('direct link, authorized: a bookmarked extension route renders the surface inside the stock admin gate', async () => {
    vi.stubGlobal('__runtimeConfig', { adminExtensions: [FIXTURE_CONFIG] });
    const register = () => window.registerAdminTabExtension!({
      id: FIXTURE_ID,
      render: (container) => {
        container.innerHTML = '<div data-testid="fixture-extension-content">fixture surface</div>';
      },
    });
    renderAdminAt('/admin/reports-daily');
    await evaluateExtensionScript(FIXTURE_CONFIG.scriptUrl, register);
    await screen.findByTestId('admin-app');
    expect(await screen.findByTestId('fixture-extension-content')).toBeInTheDocument();
    expect(screen.queryByTestId('admin-denied-back-btn')).not.toBeInTheDocument();
  });

  it('direct link, unauthorized: the stock gate refuses before any extension surface or script exists', async () => {
    vi.stubGlobal('__runtimeConfig', { adminExtensions: [FIXTURE_CONFIG] });
    mockAdminStatus(false);
    renderAdminAt('/admin/reports-daily');
    expect(await screen.findByTestId('admin-denied-back-btn')).toBeInTheDocument();
    expect(window.registerAdminTabExtension).toBeUndefined();
    expect(screen.queryByTestId('fixture-extension-content')).not.toBeInTheDocument();
    expect(screen.queryByTestId('nav-extension-fixture-tab')).not.toBeInTheDocument();
    expect(extensionScriptsInjected()).toBe(0);
  });
});

describe('route and bundle isolation (review fixes)', () => {
  beforeEach(() => {
    __resetAdminTabExtensionsForTests();
    sessionStorage.clear();
    seedAdminSession();
    mockAdminStatus(true);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    __resetAdminTabExtensionsForTests();
  });

  it('stock routes are reserved: colliding extension routes are ignored so stock navigation wins', () => {
    vi.stubGlobal('__runtimeConfig', {
      adminExtensions: [
        { id: 'conflict-eq', label: 'Equal', routePath: '/admin/logs', scriptUrl: '/extensions/a.js' },
        { id: 'conflict-child', label: 'Child', routePath: '/admin/rbac/organizations', scriptUrl: '/extensions/b.js' },
        { id: 'conflict-parent', label: 'Parent', routePath: '/admin/rbac', scriptUrl: '/extensions/c.js' },
        { id: 'clean', label: 'Clean', routePath: '/admin/reports-daily', scriptUrl: '/extensions/d.js' },
      ],
    });
    const configs = readAdminTabExtensionConfigs();
    expect(configs.map((item) => item.id)).toEqual(['clean']);
  });

  it('duplicate ids and duplicate or overlapping extension routes are rejected', () => {
    vi.stubGlobal('__runtimeConfig', {
      adminExtensions: [
        { id: 'dup-id', label: 'A', routePath: '/admin/one', scriptUrl: '/extensions/a.js' },
        { id: 'dup-id', label: 'B', routePath: '/admin/two', scriptUrl: '/extensions/b.js' },
        { id: 'dup-route-a', label: 'C', routePath: '/admin/shared', scriptUrl: '/extensions/c.js' },
        { id: 'dup-route-b', label: 'D', routePath: '/admin/shared/sub', scriptUrl: '/extensions/d.js' },
      ],
    });
    const configs = readAdminTabExtensionConfigs();
    expect(configs.map((item) => item.id)).toEqual(['dup-id', 'dup-route-a']);
  });

  it('invalid asset configuration is ignored: foreign origin, outside the deploy-owned prefix, traversal, bad prefix falls back', () => {
    vi.stubGlobal('__runtimeConfig', {
      adminExtensionAssetPrefix: 'relative/no-slash',
      adminExtensions: [
        { id: 'foreign', label: 'A', routePath: '/admin/a', scriptUrl: 'https://elsewhere.example/extensions/a.js' },
        { id: 'protocol-relative', label: 'B', routePath: '/admin/b', scriptUrl: '//elsewhere.example/extensions/b.js' },
        { id: 'outside', label: 'C', routePath: '/admin/c', scriptUrl: '/assets/outside.js' },
        { id: 'traverse', label: 'D', routePath: '/admin/d', scriptUrl: '/extensions/../secrets.js' },
        { id: 'with-query', label: 'E', routePath: '/admin/e', scriptUrl: '/extensions/with-query.js?v=1' },
        { id: 'valid', label: 'F', routePath: '/admin/f', scriptUrl: '/extensions/valid.js' },
      ],
    });
    const configs = readAdminTabExtensionConfigs();
    expect(configs.map((item) => item.id)).toEqual(['with-query', 'valid']);
    expect(configs[0].scriptUrl).toBe('/extensions/with-query.js?v=1');
  });

  it('active-tab matching is exact or segment-boundary: /admin/reports never claims /admin/reports-daily', () => {
    const extensions = [
      { config: { id: 'short', label: 'Short', routePath: '/admin/reports', scriptUrl: '/extensions/s.js' }, status: 'available' as const, render: () => undefined },
    ];
    expect(extensionForPath(extensions, '/admin/reports')?.config.id).toBe('short');
    expect(extensionForPath(extensions, '/admin/reports/sub')?.config.id).toBe('short');
    expect(extensionForPath(extensions, '/admin/reports-daily')).toBeUndefined();
    expect(extensionForPath([], '/admin/reports')).toBeUndefined();
  });

  it('the fixture extension unmounts on tab switch and logout, and remounts cleanly on re-entry', async () => {
    vi.stubGlobal('__runtimeConfig', {
      adminExtensions: [FIXTURE_CONFIG],
    });
    const calls: string[] = [];
    const register = () => window.registerAdminTabExtension!({
      id: FIXTURE_ID,
      render: (container) => {
        calls.push('render');
        container.innerHTML = `<div data-testid="fixture-extension-content">${calls.length}</div>`;
        return () => calls.push('dispose');
      },
      unmount: () => calls.push('unmount'),
    });
    const root = renderAdminAt('/admin/reports-daily');
    await evaluateExtensionScript(FIXTURE_CONFIG.scriptUrl, register);
    await screen.findByTestId('fixture-extension-content');
    // Tab switch: stock navigation wins, the extension is torn down.
    await userEvent.click(screen.getByTestId('goto-rbac'));
    await screen.findByTestId('stock-rbac');
    expect(calls.filter((c) => c === 'dispose')).toHaveLength(1);
    expect(calls.filter((c) => c === 'unmount')).toHaveLength(1);
    // Re-entry mounts cleanly again.
    await userEvent.click(screen.getByTestId('goto-reports'));
    expect(await screen.findByTestId('fixture-extension-content')).toBeInTheDocument();
    expect(calls.filter((c) => c === 'render')).toHaveLength(2);
    // Logout teardown: the console unmounting on logout disposes the
    // surface and calls the extension unmount hook the same way tab
    // navigation does.
    root.unmount();
    expect(calls.filter((c) => c === 'dispose')).toHaveLength(2);
    expect(calls.filter((c) => c === 'unmount')).toHaveLength(2);
    expect(calls.filter((c) => c === 'render')).toHaveLength(2);
  });
});
