import { useState, useEffect } from 'react';
import { Outlet, Link, useNavigate, useLocation } from 'react-router-dom';
import { toast } from 'sonner';
import { useAuth } from '../features/auth/AuthContext';
import { api } from '../lib/api/client';
import { AUTH_STEP_UP_COMPLETE, AUTH_STEP_UP_CANCELLED } from '../lib/events';
import { ThemeToggle } from '../components/ui/ThemeToggle';

// Inline SVG icons — consistent sizing with w-5 h-5
const Icons = {
    dashboard: <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M4 5a1 1 0 011-1h14a1 1 0 011 1v2a1 1 0 01-1 1H5a1 1 0 01-1-1V5zM4 13a1 1 0 011-1h6a1 1 0 011 1v6a1 1 0 01-1 1H5a1 1 0 01-1-1v-6zM16 13a1 1 0 011-1h2a1 1 0 011 1v6a1 1 0 01-1 1h-2a1 1 0 01-1-1v-6z" /></svg>,
    apps: <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M4 6a2 2 0 012-2h2a2 2 0 012 2v2a2 2 0 01-2 2H6a2 2 0 01-2-2V6zM14 6a2 2 0 012-2h2a2 2 0 012 2v2a2 2 0 01-2 2h-2a2 2 0 01-2-2V6zM4 16a2 2 0 012-2h2a2 2 0 012 2v2a2 2 0 01-2 2H6a2 2 0 01-2-2v-2zM14 16a2 2 0 012-2h2a2 2 0 012 2v2a2 2 0 01-2 2h-2a2 2 0 01-2-2v-2z" /></svg>,
    policy: <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" /></svg>,
    audit: <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2m-3 7h3m-3 4h3m-6-4h.01M9 16h.01" /></svg>,
    branding: <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M7 21a4 4 0 01-4-4V5a2 2 0 012-2h4a2 2 0 012 2v12a4 4 0 01-4 4zm0 0h12a2 2 0 002-2v-4a2 2 0 00-2-2h-2.343M11 7.343l1.657-1.657a2 2 0 012.828 0l2.829 2.829a2 2 0 010 2.828l-8.486 8.485M7 17h.01" /></svg>,
    domain: <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9a9 9 0 01-9-9m9 9c1.657 0 3-4.03 3-9s-1.343-9-3-9m0 18c-1.657 0-3-4.03-3-9s1.343-9 3-9m-9 9a9 9 0 019-9" /></svg>,
    sso: <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z" /></svg>,
    loginMethods: <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" /></svg>,
    users: <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M12 4.354a4 4 0 110 5.292M15 21H3v-1a6 6 0 0112 0v1zm0 0h6v-1a6 6 0 00-9-5.197M13 7a4 4 0 11-8 0 4 4 0 018 0z" /></svg>,
    roles: <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 12l2 2 4-4M7.835 4.697a3.42 3.42 0 001.946-.806 3.42 3.42 0 014.438 0 3.42 3.42 0 001.946.806 3.42 3.42 0 013.138 3.138 3.42 3.42 0 00.806 1.946 3.42 3.42 0 010 4.438 3.42 3.42 0 00-.806 1.946 3.42 3.42 0 01-3.138 3.138 3.42 3.42 0 00-1.946.806 3.42 3.42 0 01-4.438 0 3.42 3.42 0 00-1.946-.806 3.42 3.42 0 01-3.138-3.138 3.42 3.42 0 00-.806-1.946 3.42 3.42 0 010-4.438 3.42 3.42 0 00.806-1.946 3.42 3.42 0 013.138-3.138z" /></svg>,
    team: <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M17 20h5v-2a3 3 0 00-5.356-1.857M17 20H7m10 0v-2c0-.656-.126-1.283-.356-1.857M7 20H2v-2a3 3 0 015.356-1.857M7 20v-2c0-.656.126-1.283.356-1.857m0 0a5.002 5.002 0 019.288 0M15 7a3 3 0 11-6 0 3 3 0 016 0zm6 3a2 2 0 11-4 0 2 2 0 014 0zM7 10a2 2 0 11-4 0 2 2 0 014 0z" /></svg>,
    billing: <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M3 10h18M7 15h1m4 0h1m-7 4h12a3 3 0 003-3V8a3 3 0 00-3-3H6a3 3 0 00-3 3v8a3 3 0 003 3z" /></svg>,
    apiKeys: <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4" /></svg>,
    settings: <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.066 2.573c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.573 1.066c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.066-2.573c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z" /><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" /></svg>,
    shield: <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z" /></svg>,
    logout: <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M17 16l4-4m0 0l-4-4m4 4H7m6 4v1a3 3 0 01-3 3H6a3 3 0 01-3-3V7a3 3 0 013-3h4a3 3 0 013 3v1" /></svg>,
    menu: <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M4 6h16M4 12h16M4 18h16" /></svg>,
    close: <svg className="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M6 18L18 6M6 6l12 12" /></svg>,
};

interface NavGroup {
    label: string;
    items: { name: string; path: string; icon: JSX.Element }[];
}

const navGroups: NavGroup[] = [
    {
        label: '',
        items: [
            { name: 'Dashboard', path: '/admin/dashboard', icon: Icons.dashboard },
        ],
    },
    {
        label: 'Applications',
        items: [
            { name: 'Applications', path: '/admin/applications', icon: Icons.apps },
            { name: 'API Keys', path: '/admin/api-keys', icon: Icons.apiKeys },
        ],
    },
    {
        label: 'Authentication',
        items: [
            { name: 'Login Methods', path: '/admin/authentication/login-methods', icon: Icons.loginMethods },
            { name: 'SSO Connections', path: '/admin/authentication/sso', icon: Icons.sso },
            { name: 'LDAP / Active Directory', path: '/admin/authentication/ldap', icon: Icons.sso },
            { name: 'SCIM Provisioning', path: '/admin/authentication/scim', icon: Icons.users },
            { name: 'Policies', path: '/admin/policies', icon: Icons.policy },
        ],
    },
    {
        label: 'Security',
        items: [
            { name: 'Attack Protection', path: '/admin/security/attack-protection', icon: Icons.shield },
            { name: 'Security Policies', path: '/admin/security/policies', icon: Icons.policy },
        ],
    },
    {
        label: 'User Management',
        items: [
            { name: 'Users', path: '/admin/user-management/users', icon: Icons.users },
            { name: 'Groups', path: '/admin/user-management/groups', icon: Icons.team },
            { name: 'Team Members', path: '/admin/user-management/team', icon: Icons.team },
            { name: 'Roles', path: '/admin/user-management/roles', icon: Icons.roles },
        ],
    },
    {
        label: 'Branding',
        items: [
            { name: 'Universal Login', path: '/admin/branding/login', icon: Icons.branding },
            { name: 'Custom Domains', path: '/admin/branding/domains', icon: Icons.domain },
        ],
    },
    {
        label: 'Monitoring',
        items: [
            { name: 'Audit Logs', path: '/admin/monitoring/logs', icon: Icons.audit },
        ],
    },
    {
        label: 'Settings',
        items: [
            { name: 'Billing', path: '/admin/settings/billing', icon: Icons.billing },
            { name: 'General', path: '/admin/settings/general', icon: Icons.settings },
            { name: 'Vault / BYOK', path: '/admin/settings/vault', icon: Icons.sso },
        ],
    },
];

const allNavItems = navGroups.flatMap(g => g.items);

export default function AdminLayout() {
    const navigate = useNavigate();
    const location = useLocation();
    const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);
    const { isAuthenticated, isLoading, user, logout, token } = useAuth();
    // Server-driven admin gate. Tri-state:
    //   - 'checking': probe in flight, render a placeholder (no children yet)
    //   - 'stepup'  : capsule asked for a higher AAL; the global StepUpModal is
    //                 open and we wait for it to complete or be cancelled
    //   - 'allowed' : `EiaaAuthzLayer::AdminManage` capsule said Allow → render shell
    //   - 'denied'  : capsule said Deny (or 401/network) → redirect away
    //
    // EIAA invariant: the authorization decision lives on the server. We
    // never decode the JWT in the browser to check `session_type`, roles,
    // permissions, or any other entitlement-shaped field. The probe to
    // `/api/admin/v1/whoami` is the only acceptable "is this caller an
    // admin?" question — and the answer comes from the capsule, not the
    // token.
    const [adminAccess, setAdminAccess] = useState<'checking' | 'stepup' | 'allowed' | 'denied'>('checking');

    useEffect(() => {
        if (isLoading) return;
        if (!isAuthenticated) {
            navigate('/u/admin');
            return;
        }
        // Don't probe until there is an actual token — on mount isAuthenticated
        // can be true while the silent refresh is still in flight.
        if (!token) return;

        // Only show the "checking" wall when we don't yet have a confirmed
        // decision. If the layout is already allowed, a silent token refresh
        // re-running this effect must NOT reset to 'checking' — that would
        // replace the entire layout with the spinner on every refresh cycle,
        // causing the first click after a refresh to go nowhere.
        setAdminAccess(prev => prev === 'allowed' ? 'allowed' : 'checking');
        let cancelled = false;
        let waitingForStepUp = false;
        let afterStepUp = false;

        const probe = async () => {
            try {
                await api.get('/api/admin/v1/whoami');
                if (!cancelled) setAdminAccess('allowed');
            } catch (err: unknown) {
                if (cancelled) return;
                const resp = (err as { response?: { status?: number; data?: { error?: string } } })?.response;
                if (resp?.status === 401) {
                    setAdminAccess('denied');
                    return;
                }
                // 403 AUTH_STEP_UP_REQUIRED: the API client has already opened
                // the StepUpModal. Stay on the admin route and re-probe once
                // the user completes it, instead of bouncing to the profile.
                if (resp?.status === 403 && resp.data?.error === 'AUTH_STEP_UP_REQUIRED' && !afterStepUp) {
                    waitingForStepUp = true;
                    setAdminAccess('stepup');
                    return;
                }
                if (afterStepUp && resp?.data?.error === 'AUTH_STEP_UP_REQUIRED') {
                    toast.error('Admin access needs a higher assurance level than this session has (for example a passkey).');
                }
                // 403 (capsule denied) or any other failure → not an admin
                // session for this caller. Send them to the user surface.
                setAdminAccess('denied');
                navigate('/account/profile');
            }
        };

        const onStepUpComplete = () => {
            if (!waitingForStepUp) return;
            waitingForStepUp = false;
            afterStepUp = true;
            setAdminAccess('checking');
            void probe();
        };
        const onStepUpCancelled = () => {
            if (!waitingForStepUp) return;
            waitingForStepUp = false;
            setAdminAccess('denied');
            navigate('/account/profile');
        };
        window.addEventListener(AUTH_STEP_UP_COMPLETE, onStepUpComplete);
        window.addEventListener(AUTH_STEP_UP_CANCELLED, onStepUpCancelled);

        void probe();
        return () => {
            cancelled = true;
            window.removeEventListener(AUTH_STEP_UP_COMPLETE, onStepUpComplete);
            window.removeEventListener(AUTH_STEP_UP_CANCELLED, onStepUpCancelled);
        };
        // token is intentionally omitted from deps: silent refreshes rotate the
        // token string but do not change the session — re-probing on every
        // refresh would blank the layout mid-navigation. We re-probe only when
        // isAuthenticated or isLoading changes (actual session transitions).
    }, [isAuthenticated, isLoading, navigate]);

    // Close mobile menu on route change
    useEffect(() => {
        setIsMobileMenuOpen(false);
    }, [location.pathname]);

    const handleLogout = async () => {
        await logout();
        toast.success('Logged out');
    };

    const isActive = (path: string) => location.pathname === path || location.pathname.startsWith(path + '/');

    const currentPageName = allNavItems.find(i => isActive(i.path))?.name
        || allNavItems.find(i => location.pathname.startsWith(i.path))?.name
        || 'Dashboard';

    // Don't render the admin shell (or its children) until the server has
    // confirmed `admin:manage` is allowed. This prevents:
    //   1. A flash of admin UI for users who lack admin access.
    //   2. Child routes firing their own admin API calls before we know
    //      whether the session can use them.
    if (adminAccess !== 'allowed') {
        return (
            <div className="h-screen bg-background flex items-center justify-center text-muted-foreground text-sm">
                {adminAccess === 'checking'
                    ? 'Verifying admin access…'
                    : adminAccess === 'stepup'
                        ? 'Waiting for identity verification…'
                        : 'Redirecting…'}
            </div>
        );
    }

    return (
        <div className="h-screen bg-background font-sans text-foreground flex overflow-hidden">
            {/* Mobile overlay */}
            {isMobileMenuOpen && (
                <div
                    className="fixed inset-0 bg-black/60 backdrop-blur-sm z-40 lg:hidden"
                    onClick={() => setIsMobileMenuOpen(false)}
                />
            )}

            {/* Sidebar */}
            <aside
                className={`
                    fixed inset-y-0 left-0 z-50 w-72 bg-card border-r border-border transform transition-transform duration-300 ease-in-out
                    flex flex-col
                    ${isMobileMenuOpen ? 'translate-x-0' : '-translate-x-full'}
                    lg:static lg:translate-x-0
                `}
            >
                {/* Logo */}
                <div className="h-16 flex items-center justify-between px-6 border-b border-border">
                    <div className="flex items-center gap-3">
                        <div className="w-8 h-8 rounded-lg bg-gradient-to-tr from-primary to-primary/60 flex items-center justify-center shadow-lg shadow-primary/20">
                            <span className="font-bold text-primary-foreground text-lg leading-none font-heading">ID</span>
                        </div>
                        <div>
                            <h1 className="font-bold text-lg text-foreground leading-none font-heading">IDaaS</h1>
                            <span className="text-[10px] font-medium text-muted-foreground tracking-wider uppercase">Management Console</span>
                        </div>
                    </div>
                    <button
                        onClick={() => setIsMobileMenuOpen(false)}
                        className="lg:hidden p-1 rounded-lg text-muted-foreground hover:text-foreground hover:bg-accent transition-colors"
                    >
                        {Icons.close}
                    </button>
                </div>

                {/* Navigation */}
                <nav className="flex-1 overflow-y-auto scrollbar-hide py-4 px-3">
                    {navGroups.map((group, gi) => (
                        <div key={gi} className={group.label ? 'mt-6 first:mt-0' : ''}>
                            {group.label && (
                                <div className="px-3 mb-2 text-[11px] font-semibold text-muted-foreground uppercase tracking-wider font-heading">
                                    {group.label}
                                </div>
                            )}
                            <div className="space-y-0.5">
                                {group.items.map((item) => {
                                    const active = isActive(item.path);
                                    return (
                                        <Link
                                            key={item.path}
                                            to={item.path}
                                            className={`flex items-center gap-3 px-3 py-2.5 rounded-xl transition-all duration-200 group min-h-[44px] ${active
                                                ? 'bg-primary/10 text-primary'
                                                : 'text-muted-foreground hover:text-foreground hover:bg-accent'
                                            }`}
                                        >
                                            <div className={`p-1 rounded-lg transition-colors ${active ? 'text-primary' : 'text-muted-foreground group-hover:text-foreground'}`}>
                                                {item.icon}
                                            </div>
                                            <span className={`text-sm ${active ? 'font-semibold' : 'font-medium'}`}>{item.name}</span>
                                            {active && (
                                                <div className="ml-auto w-1.5 h-1.5 rounded-full bg-primary shadow-[0_0_8px] shadow-primary/50" />
                                            )}
                                        </Link>
                                    );
                                })}
                            </div>
                        </div>
                    ))}
                </nav>

                {/* Bottom user section */}
                <div className="p-4 border-t border-border">
                    <button
                        onClick={handleLogout}
                        className="flex items-center gap-3 w-full p-2.5 rounded-xl text-muted-foreground hover:text-destructive hover:bg-destructive/5 transition-colors group min-h-[44px]"
                    >
                        <div className="p-1.5 rounded-lg bg-muted text-muted-foreground group-hover:text-destructive group-hover:bg-destructive/10 transition-colors">
                            {Icons.logout}
                        </div>
                        <div className="flex-1 text-left min-w-0">
                            <p className="text-sm font-medium text-foreground truncate">
                                {user?.first_name && user?.last_name
                                    ? `${user.first_name} ${user.last_name}`
                                    : user?.email?.split('@')[0] || 'Admin User'}
                            </p>
                            <p className="text-xs text-muted-foreground">Sign out</p>
                        </div>
                    </button>
                </div>
            </aside>

            {/* Main Content */}
            <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
                {/* Mobile header */}
                <header className="h-16 flex items-center justify-between px-4 border-b border-border bg-card/80 backdrop-blur-md lg:hidden z-30 sticky top-0">
                    <div className="flex items-center gap-3">
                        <button
                            onClick={() => setIsMobileMenuOpen(true)}
                            className="p-2 -ml-2 text-muted-foreground hover:text-foreground rounded-xl hover:bg-accent min-h-[44px] min-w-[44px] flex items-center justify-center transition-colors"
                        >
                            {Icons.menu}
                        </button>
                        <span className="font-bold text-lg text-foreground font-heading">{currentPageName}</span>
                    </div>
                    <ThemeToggle />
                </header>

                <main className="flex-1 overflow-y-auto p-4 lg:p-8 scroll-smooth">
                    <div className="max-w-7xl mx-auto space-y-8">
                        {/* Desktop header bar */}
                        <div className="hidden lg:flex items-center justify-between">
                            <div>
                                <h2 className="text-2xl font-bold text-foreground tracking-tight font-heading">{currentPageName}</h2>
                                <p className="text-sm text-muted-foreground mt-1">Manage your identity platform</p>
                            </div>
                            <div className="flex items-center gap-3">
                                <ThemeToggle />
                                <div className="h-9 px-3 flex items-center gap-2 rounded-full bg-emerald-500/10 border border-emerald-500/20 text-emerald-500 text-xs font-semibold font-heading">
                                    <span className="relative flex h-2 w-2">
                                        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
                                        <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
                                    </span>
                                    System Operational
                                </div>
                            </div>
                        </div>
                        <Outlet />
                    </div>
                </main>
            </div>
        </div>
    );
}
