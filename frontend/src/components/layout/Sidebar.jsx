import React, { useState, useEffect, useRef, useMemo } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import {
    LayoutDashboard, Monitor, BarChart3, Gauge,
    Network, Link, Route, Globe, Zap, Sliders,
    ShieldCheck, ArrowRightLeft, MapPin, Wifi, Tv, Lock, ShieldAlert,
    KeyRound, Power, Shield, Server, Clock, Bell, Stethoscope, ScrollText,
    Settings, Box, ExternalLink, ChevronDown, Search, X, LogOut,
    PanelLeftClose, PanelLeftOpen
} from 'lucide-react';
import { API_ENDPOINTS, authFetch } from '../../apiConfig';
import './Sidebar.css';

const NAV_GROUPS = [
    {
        id: 'overview',
        label: 'Overview',
        items: [
            { icon: LayoutDashboard, label: 'Dashboard', path: '/' },
            { icon: Monitor, label: 'Devices', path: '/clients' },
            { icon: BarChart3, label: 'Traffic Stats', path: '/stats' },
            { icon: Gauge, label: 'Device Bandwidth', path: '/device-traffic' },
        ],
    },
    {
        id: 'networking',
        label: 'Networking',
        items: [
            { icon: Network, label: 'Interfaces & VLANs', path: '/interfaces' },
            { icon: Link, label: 'Link Bonding', path: '/bonding' },
            { icon: Route, label: 'Static Routing', path: '/routing' },
            { icon: Globe, label: 'Dynamic Routing', path: '/dynamic-routing' },
            { icon: Zap, label: 'Multi-WAN', path: '/multi-wan' },
            { icon: Sliders, label: 'Traffic Control (QoS)', path: '/traffic' },
        ],
    },
    {
        id: 'security',
        label: 'Security & Access',
        items: [
            { icon: ShieldCheck, label: 'Firewall & Aliases', path: '/firewall' },
            { icon: ArrowRightLeft, label: 'Port Forwarding', path: '/port-forwarding' },
            { icon: MapPin, label: 'GeoBlocking', path: '/geoblocking' },
            { icon: Wifi, label: 'Guest / IoT', path: '/guest-access' },
            { icon: Tv, label: 'Device Access', path: '/device-access' },
            { icon: Lock, label: 'IDS / IPS Security', path: '/security' },
            { icon: ShieldAlert, label: 'Parental Controls', path: '/parental-controls' },
        ],
    },
    {
        id: 'remote',
        label: 'VPN & Remote',
        items: [
            { icon: KeyRound, label: 'Remote Access (VPN)', path: '/remote-access' },
            { icon: Power, label: 'Wake-on-LAN', path: '/wake-on-lan' },
        ],
    },
    {
        id: 'system',
        label: 'System & Logs',
        items: [
            { icon: Shield, label: 'DNS Analytics', path: '/dns-analytics' },
            { icon: Server, label: 'Services', path: '/services' },
            { icon: Clock, label: 'Scheduling', path: '/scheduling' },
            { icon: Bell, label: 'Notifications', path: '/notifications' },
            { icon: Stethoscope, label: 'Diagnostics', path: '/diagnostics' },
            { icon: ScrollText, label: 'Audit Logs', path: '/audit-logs' },
            { icon: Settings, label: 'Settings', path: '/settings' },
            {
                id: 'unifi',
                icon: Box,
                label: 'UniFi Controller',
                external: true,
            },
        ],
    },
];

const Sidebar = ({ isOpen, toggleSidebar, isCollapsed = false, toggleCollapsed, onLogout }) => {
    const location = useLocation();
    const searchInputRef = useRef(null);
    const [query, setQuery] = useState('');
    const [customUnifiUrl, setCustomUnifiUrl] = useState(() => {
        try {
            return localStorage.getItem('sr_unifi_url') || '';
        } catch {
            return '';
        }
    });

    useEffect(() => {
        let mounted = true;
        authFetch(API_ENDPOINTS.SETTINGS)
            .then((res) => (res.ok ? res.json() : null))
            .then((data) => {
                if (mounted && data && typeof data.unifi_url === 'string') {
                    setCustomUnifiUrl(data.unifi_url);
                    try {
                        localStorage.setItem('sr_unifi_url', data.unifi_url);
                    } catch {
                        // Ignore storage errors
                    }
                }
            })
            .catch(() => {});

        const onSettingsUpdated = (e) => {
            if (e.detail && typeof e.detail.unifi_url === 'string') {
                setCustomUnifiUrl(e.detail.unifi_url);
                try {
                    localStorage.setItem('sr_unifi_url', e.detail.unifi_url);
                } catch {
                    // Ignore storage errors
                }
            }
        };
        window.addEventListener('sr-settings-updated', onSettingsUpdated);
        return () => {
            mounted = false;
            window.removeEventListener('sr-settings-updated', onSettingsUpdated);
        };
    }, []);

    const unifiHref = customUnifiUrl || `https://${window.location.hostname}:8443`;

    const activeGroupId = useMemo(() => {
        const match = NAV_GROUPS.find((g) =>
            g.items.some((item) => !item.external && item.path === location.pathname)
        );
        return match ? match.id : null;
    }, [location.pathname]);

    const [prevActiveGroupId, setPrevActiveGroupId] = useState(activeGroupId);
    const [openGroups, setOpenGroups] = useState(() =>
        activeGroupId ? { [activeGroupId]: true } : {}
    );

    // Keep only the active category open when navigating to a different category
    if (activeGroupId !== prevActiveGroupId) {
        setPrevActiveGroupId(activeGroupId);
        setOpenGroups(activeGroupId ? { [activeGroupId]: true } : {});
    }

    // Keyboard shortcut: Cmd+K / Ctrl+K focuses search, Escape clears
    useEffect(() => {
        const onKeyDown = (e) => {
            if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
                e.preventDefault();
                if (isCollapsed && toggleCollapsed) {
                    toggleCollapsed();
                    setTimeout(() => searchInputRef.current?.focus(), 60);
                } else {
                    searchInputRef.current?.focus();
                }
            } else if (e.key === 'Escape' && document.activeElement === searchInputRef.current) {
                setQuery('');
                searchInputRef.current?.blur();
            }
        };
        window.addEventListener('keydown', onKeyDown);
        return () => window.removeEventListener('keydown', onKeyDown);
    }, [isCollapsed, toggleCollapsed]);

    const toggleGroup = (id) => {
        setOpenGroups((prev) => ({ ...prev, [id]: !prev[id] }));
    };

    const filteredGroups = useMemo(() => {
        const q = query.trim().toLowerCase();
        if (!q) return NAV_GROUPS;
        return NAV_GROUPS.map((group) => ({
            ...group,
            items: group.items.filter((item) => item.label.toLowerCase().includes(q)),
        })).filter((group) => group.items.length > 0);
    }, [query]);

    const isSearching = query.trim().length > 0;

    return (
        <>
            <aside className={`sidebar ${isOpen ? 'open' : ''} ${isCollapsed ? 'collapsed' : ''}`}>
                <div className="sidebar-header">
                    <div
                        className="logo-area"
                        onClick={isCollapsed ? toggleCollapsed : undefined}
                        title={isCollapsed ? 'Expand sidebar' : undefined}
                    >
                        <div className="logo-icon">SR</div>
                        <span className="logo-text">SoftRouter</span>
                    </div>
                    {toggleCollapsed && (
                        <button
                            type="button"
                            className="rail-toggle-btn"
                            onClick={toggleCollapsed}
                            aria-label={isCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
                            title={isCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
                        >
                            {isCollapsed ? <PanelLeftOpen size={17} /> : <PanelLeftClose size={17} />}
                        </button>
                    )}
                    <button className="mobile-close" onClick={toggleSidebar} aria-label="Close navigation">
                        <X size={24} />
                    </button>
                </div>

                {isCollapsed ? (
                    <button
                        type="button"
                        className="sidebar-search-rail-btn"
                        onClick={() => {
                            toggleCollapsed?.();
                            setTimeout(() => searchInputRef.current?.focus(), 60);
                        }}
                        title="Search pages (⌘K)"
                        aria-label="Search pages"
                    >
                        <Search size={16} />
                    </button>
                ) : (
                    <div className="sidebar-search">
                        <Search size={14} className="sidebar-search-icon" />
                        <input
                            ref={searchInputRef}
                            type="text"
                            value={query}
                            onChange={(e) => setQuery(e.target.value)}
                            placeholder="Search pages..."
                            aria-label="Search navigation pages"
                            className="sidebar-search-input"
                        />
                        {query ? (
                            <button
                                type="button"
                                className="sidebar-search-clear"
                                onClick={() => setQuery('')}
                                aria-label="Clear search"
                            >
                                <X size={13} />
                            </button>
                        ) : (
                            <kbd className="sidebar-search-kbd">⌘K</kbd>
                        )}
                    </div>
                )}

                <nav className="sidebar-nav">
                    {filteredGroups.length === 0 ? (
                        <div className="sidebar-empty">No pages match &ldquo;{query}&rdquo;</div>
                    ) : (
                        filteredGroups.map((group) => {
                            const expanded = isCollapsed || isSearching || !!openGroups[group.id];
                            const hasActiveDot = group.id === activeGroupId && !expanded;
                            return (
                                <div key={group.id} className="nav-group">
                                    {!isCollapsed && (
                                        <button
                                            type="button"
                                            className="nav-group-header"
                                            onClick={() => toggleGroup(group.id)}
                                            aria-expanded={expanded}
                                        >
                                            <span className="nav-group-title">
                                                {hasActiveDot && (
                                                    <span className="nav-group-active-dot" aria-hidden="true" />
                                                )}
                                                <span>{group.label}</span>
                                            </span>
                                            <ChevronDown
                                                size={14}
                                                className={`nav-group-chevron ${expanded ? 'expanded' : ''}`}
                                            />
                                        </button>
                                    )}

                                    <div
                                        className={`nav-group-collapse ${expanded ? 'expanded' : ''}`}
                                        aria-hidden={!expanded}
                                        inert={!expanded ? true : undefined}
                                    >
                                        <div className="nav-group-items">
                                            {group.items.map((item) =>
                                                item.external ? (
                                                    <React.Fragment key={item.label}>
                                                        {!isCollapsed && <div className="nav-external-divider" />}
                                                        <a
                                                            href={item.id === 'unifi' ? unifiHref : item.path}
                                                            target="_blank"
                                                            rel="noopener noreferrer"
                                                            className="nav-item external"
                                                            title={isCollapsed ? item.label : undefined}
                                                        >
                                                            <item.icon size={18} className="nav-icon" />
                                                            <span className="nav-label">{item.label}</span>
                                                            <span className="external-pill">
                                                                EXT <ExternalLink size={11} />
                                                            </span>
                                                        </a>
                                                    </React.Fragment>
                                                ) : (
                                                    <NavLink
                                                        key={item.path}
                                                        to={item.path}
                                                        title={isCollapsed ? item.label : undefined}
                                                        onClick={() => {
                                                            if (isOpen) toggleSidebar();
                                                        }}
                                                        className={({ isActive }) =>
                                                            `nav-item ${isActive ? 'active' : ''}`
                                                        }
                                                    >
                                                        <item.icon size={18} className="nav-icon" />
                                                        <span className="nav-label">{item.label}</span>
                                                    </NavLink>
                                                )
                                            )}
                                        </div>
                                    </div>
                                </div>
                            );
                        })
                    )}
                </nav>

                <div className="sidebar-footer">
                    <button className="logout-btn" onClick={onLogout} title="Sign Out">
                        <LogOut size={17} />
                        <span>Sign Out</span>
                    </button>
                    <div className="status-indicator online" title="System Online">
                        <span className="dot"></span>
                        <span>Online</span>
                    </div>
                </div>
            </aside>

            {isOpen && <div className="sidebar-overlay" onClick={toggleSidebar}></div>}
        </>
    );
};

export default Sidebar;
