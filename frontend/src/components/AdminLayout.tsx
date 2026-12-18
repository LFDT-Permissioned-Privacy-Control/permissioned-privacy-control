import { ErrorInfo, Component, ReactNode } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { Tabs, TabsList, TabsTrigger } from './ui/tabs';
import { Shield, Activity, ScrollText, Users, FileKey, Scale, Puzzle } from 'lucide-react';
import { extensionForPath, type AdminTabExtension } from '../admin/extensions';
import { TooltipProvider } from './ui/tooltip';
import { cn } from '../lib/utils';

export type AdminTab = 'rbac' | 'compliance' | 'disclosure' | 'logs' | 'diagnostics' | 'none' | `ext:${string}`;

interface ErrorBoundaryState {
  hasError: boolean;
  error: Error | null;
}

class ErrorBoundary extends Component<{ children: ReactNode }, ErrorBoundaryState> {
  constructor(props: { children: ReactNode }) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, error };
  }

  componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error('React Error Boundary caught an error:', error, errorInfo);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-neutral-100 flex items-center justify-center p-8">
          <div className="bg-white border border-neutral-200 rounded-xl shadow-card p-8 text-center max-w-md animate-fade-in">
            <div className="w-16 h-16 mx-auto mb-4 rounded-full bg-error-light flex items-center justify-center">
              <Shield className="w-8 h-8 text-error-dark" />
            </div>
            <h2 className="text-xl font-semibold text-neutral-900 mb-2">Something went wrong</h2>
            <p className="text-neutral-500 mb-6">
              {this.state.error?.message || 'An unexpected error occurred'}
            </p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="rounded-full bg-primary px-6 py-2.5 text-white transition-colors hover:bg-primary-600 hover:shadow-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/40 focus-visible:ring-offset-2"
            >
              Reload Page
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}

export interface AdminNavigationItem {
  id: string;
  label: string;
  // The caller owns the exact destination, including any permitted query.
  path: string;
  icon?: ReactNode;
  disabled?: boolean;
  secondary?: boolean;
}
export interface AdminNavigation {
  items: readonly AdminNavigationItem[];
  activeId: string | null;
  action?: ReactNode;
}
interface AdminLayoutProps {
  accountMenu: ReactNode;
  children: ReactNode;
  disabledTabs?: AdminTab[];
  showNavigation?: boolean;
  notice?: ReactNode;
  navigation?: AdminNavigation;
  // Registered admin tab extensions (trusted deploy-time configuration),
  // shown in the stock tab navigation. None by default.
  extensions?: readonly AdminTabExtension[];
}

// The established product shell is shared without importing any authentication
// provider or data client. Each runtime owns its account/session boundary.
export function AdminLayout({ accountMenu, children, disabledTabs = [], showNavigation = true, notice, navigation, extensions = [] }: AdminLayoutProps) {
  const location = useLocation();
  const navigate = useNavigate();
  const primaryItems = navigation?.items.filter(item => !item.secondary) ?? [];
  const secondaryItems = navigation?.items.filter(item => item.secondary) ?? [];

  // Derive active tab from URL
  const getActiveTab = (): AdminTab => {
    // Registered admin tab extensions claim their configured route first;
    // with none registered this never matches (stock behavior only).
    // Exact or segment-boundary match only: /admin/reports must never claim
    // /admin/reports-daily.
    const extension = extensionForPath(extensions, location.pathname);
    if (extension) return extension.config.placement === 'contracts' ? 'rbac' : `ext:${extension.config.id}`;
    if (location.pathname.includes('/account')) return 'none';
    if (location.pathname.includes('/rbac')) return 'rbac';
    if (location.pathname.includes('/compliance')) return 'compliance';
    if (location.pathname.includes('/disclosure')) return 'disclosure';
    if (location.pathname.includes('/logs')) return 'logs';
    if (location.pathname.includes('/diagnostics')) return 'diagnostics';
    // Default landing tab is RBAC (primary tier-2 admin work). The
    // diagnostics tab is intentionally last in the nav and not the
    // landing page — see findings doc #2.
    return 'rbac';
  };

  const activeTab = getActiveTab();

  const handleTabChange = (value: string) => {
    // Preserve org selection across tab switches
    const orgParam = new URLSearchParams(location.search).get('org');
    const suffix = orgParam ? `?org=${orgParam}` : '';

    if (value.startsWith('ext:')) {
      const extension = extensions.find((item) => `ext:${item.config.id}` === value);
      if (extension) navigate(extension.config.routePath + suffix);
      return;
    }

    switch (value) {
      case 'rbac':
        navigate('/admin/rbac' + suffix);
        break;
      case 'compliance':
        navigate('/admin/compliance' + suffix);
        break;
      case 'disclosure':
        navigate('/admin/disclosure' + suffix);
        break;
      case 'logs':
        navigate('/admin/logs');
        break;
      case 'diagnostics':
        navigate('/admin/diagnostics');
        break;
    }
  };

  return (
    <ErrorBoundary>
      <TooltipProvider delayDuration={500}>
        <div className="min-h-screen bg-neutral-100" data-testid="admin-app">
        {/* Navigation Header */}
        <header className="bg-white border-b border-neutral-200 shadow-sm sticky top-0 z-40" data-testid="admin-header">
          <div className={cn("mx-auto px-4 py-4 sm:px-6", navigation ? "max-w-screen-2xl" : "max-w-7xl")}>
            <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-3 lg:flex-nowrap">
              {/* Logo and Title */}
              <div className="flex min-w-0 items-center gap-3" data-testid="admin-logo">
                <div className="w-10 h-10 shrink-0 rounded-xl bg-gradient-to-br from-primary to-primary-300 flex items-center justify-center shadow-primary">
                  <Shield className="w-5 h-5 text-white" />
                </div>
                <div>
                  <h1 className="whitespace-nowrap text-base font-semibold text-neutral-900 sm:text-lg">Open Privacy Suite</h1>
                  <p className="text-xs text-neutral-500">Node Access Control</p>
                </div>
              </div>

              {/* Navigation Tabs — order: primary daily-driver tabs first
                  (RBAC → Compliance → Disclosure), forensic / diagnostic
                  tabs last (Access Logs, Diagnostics). Diagnostics replaces
                  the prior "Dashboard" landing tab; its content (system
                  status + test request panel + demo deploy) is dev / ops
                  tooling, not where admins start their day. */}
              {showNavigation && (navigation ? <div className="order-last flex w-full min-w-0 flex-wrap items-center justify-center gap-2 lg:order-none lg:w-auto lg:flex-1" data-testid="admin-navigation">
                {primaryItems.length > 0 && <Tabs value={navigation.activeId ?? ''} onValueChange={value => {
                  const item = primaryItems.find(item => item.id === value);
                  if (item && !item.disabled) navigate(item.path);
                }} className="w-full sm:w-auto" data-testid="admin-nav">
                  <TabsList aria-label="Primary administration" className="w-full justify-around sm:w-auto">
                    {primaryItems.map(item => <TabsTrigger key={item.id} value={item.id} disabled={item.disabled} aria-label={item.label} className="gap-1 px-2" data-testid={`nav-${item.id}`}>
                      {item.icon && <span aria-hidden="true" className="shrink-0 [&>svg]:w-4 [&>svg]:h-4">{item.icon}</span>}
                      <span className="hidden sm:inline">{item.label}</span>
                    </TabsTrigger>)}
                  </TabsList>
                </Tabs>}
                {secondaryItems.length > 0 && <nav aria-label="More administration" className="flex max-w-full flex-wrap items-center justify-center gap-1 rounded-lg bg-neutral-100 p-1">
                  {secondaryItems.map(item => {
                    const selected = navigation.activeId === item.id;
                    const className = cn('inline-flex items-center justify-center gap-1 whitespace-nowrap rounded-md px-2 py-1.5 text-sm font-medium transition-all duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/40',
                      selected ? 'bg-white text-primary shadow-sm' : 'text-neutral-500 hover:text-neutral-700 hover:bg-white/50', item.disabled && 'pointer-events-none opacity-50');
                    const content = <>{item.icon && <span aria-hidden="true" className="shrink-0 [&>svg]:w-4 [&>svg]:h-4">{item.icon}</span>}<span>{item.label}</span></>;
                    return item.disabled ? <span key={item.id} role="link" aria-disabled="true" className={className} data-testid={`nav-${item.id}`}>{content}</span>
                      : <Link key={item.id} to={item.path} aria-current={selected ? 'page' : undefined} className={className} data-testid={`nav-${item.id}`}>{content}</Link>;
                  })}
                </nav>}
                {navigation.action && <div className="flex shrink-0 items-center gap-2">{navigation.action}</div>}
              </div> : <Tabs value={activeTab} onValueChange={handleTabChange} className="order-last w-full lg:order-none lg:w-auto" data-testid="admin-nav">
                <TabsList className="w-full justify-around lg:w-auto">
                  <TabsTrigger disabled={disabledTabs.includes('rbac')} title={disabledTabs.includes('rbac') ? 'Not yet available in this UI preview' : undefined} aria-label="RBAC" value="rbac" className="gap-2" data-testid="nav-rbac">
                    <Users className="w-4 h-4" />
                    <span className="hidden sm:inline">RBAC</span>
                  </TabsTrigger>
                  <TabsTrigger disabled={disabledTabs.includes('compliance')} title={disabledTabs.includes('compliance') ? 'Not yet available in this UI preview' : undefined} aria-label="Compliance" value="compliance" className="gap-2">
                    <Scale className="w-4 h-4" />
                    <span className="hidden sm:inline">Compliance</span>
                  </TabsTrigger>
                  <TabsTrigger disabled={disabledTabs.includes('disclosure')} title={disabledTabs.includes('disclosure') ? 'Not yet available in this UI preview' : undefined} aria-label="Disclosure" value="disclosure" className="gap-2">
                    <FileKey className="w-4 h-4" />
                    <span className="hidden sm:inline">Disclosure</span>
                  </TabsTrigger>
                  <TabsTrigger disabled={disabledTabs.includes('logs')} title={disabledTabs.includes('logs') ? 'Not yet available in this UI preview' : undefined} aria-label="Access Logs" value="logs" className="gap-2" data-testid="nav-logs">
                    <ScrollText className="w-4 h-4" />
                    <span className="hidden sm:inline">Access Logs</span>
                  </TabsTrigger>
                  <TabsTrigger disabled={disabledTabs.includes('diagnostics')} title={disabledTabs.includes('diagnostics') ? 'Not yet available in this UI preview' : undefined} aria-label="Diagnostics" value="diagnostics" className="gap-2" data-testid="nav-diagnostics">
                    <Activity className="w-4 h-4" />
                    <span className="hidden sm:inline">Diagnostics</span>
                  </TabsTrigger>
                  {extensions.filter((item) => item.config.placement !== 'contracts').map((item) => (
                    <TabsTrigger
                      key={item.config.id}
                      value={`ext:${item.config.id}`}
                      className="gap-2"
                      data-testid={`nav-extension-${item.config.id}`}
                    >
                      <Puzzle className="w-4 h-4" />
                      <span className="hidden sm:inline">{item.config.label}</span>
                    </TabsTrigger>
                  ))}
                </TabsList>
              </Tabs>)}

              {/* Account Menu */}
              {accountMenu}
            </div>

          </div>
        </header>

        {/* Main Content */}
        <main className="max-w-7xl mx-auto px-6 py-8">
          {notice}
          <div className="animate-fade-in">
            {children}
          </div>
        </main>
      </div>
      </TooltipProvider>
    </ErrorBoundary>
  );
}
