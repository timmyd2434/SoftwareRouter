import React, { useState, useEffect, useRef, useMemo } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import {
    LayoutDashboard, Monitor, BarChart3, Gauge,
    Network, Link, Route, Globe, Zap, Sliders,
    ShieldCheck, ArrowRightLeft, MapPin, Wifi, Tv, Lock, ShieldAlert,
    KeyRound, Power, Shield, Server, Clock, Bell, Stethoscope, ScrollText,
    Settings, Box, ExternalLink, ChevronDown, Search, X, LogOut
} from 'lucide-react';
import './Sidebar.css';

const NAV_GROUPS = [
    {
        id: 'overview',
        label: 'Overview',
        defaultOpen: true,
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
        defaultOpen: true,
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
        defaultOpen: true,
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
        defaultOpen: false,
        items: [
            { icon: KeyRound, label: 'Remote Access (VPN)', path: '/remote-access' },
            { icon: Power, label: 'Wake-on-LAN', path: '/wake-on-lan' },
        ],
    },
    {
        id: 'system',
        label: 'System & Logs',
        defaultOpen: false,
        items: [
            { icon: Shield, label: 'DNS Analytics', path: '/dns-analytics' },
            { icon: Server, label: 'Services', path: '/services' },
            { icon: Clock, label: 'Scheduling', path: '/scheduling' },
            { icon: Bell, label: 'Notifications', path: '/notifications' },
            { icon: Stethoscope, label: 'Diagnostics', path: '/diagnostics' },
            { icon: ScrollText, label: 'Audit Logs', path: '/audit-logs' },
            { icon: Settings, label: 'Settings', path: '/settings' },
            {
                icon: Box,
                label: 'UniFi Controller',
                path: `https://${window.location.hostname}:8443`,
                external: true,
            },
        ],
    },
];

const STORAGE_KEY = 'sr_sidebar_groups_v1';

const Sidebar = ({ isOpen, toggleSidebar, onLogout }) => {
    const location = useLocation();
    const searchInputRef = useRef(null);
    const [query, setQuery] = useState('');

    const [openGroups, setOpenGroups] = useState(() => {
        try {
            const saved = localStorage.getItem(STORAGE_KEY);
            if (saved) return JSON.parse(saved);
        } catch {
            // Ignore localStorage parse errors
        }
        return Object.fromEntries(NAV_GROUPS.map((g) => [g.id, g.defaultOpen]));
    });

    const activeGroupId = useMemo(() => {
        const match = NAV_GROUPS.find((g) =>
            g.items.some((item) => !item.external && item.path === location.pathname)
        );
        return match ? match.id : null;
    }, [location.pathname]);

    // Persist group collapse state
    useEffect(() => {
        try {
            localStorage.setItem(STORAGE_KEY, JSON.stringify(openGroups));
        } catch {
            // Ignore storage errors
        }
    }, [openGroups]);

    // Keyboard shortcut: Cmd+K / Ctrl+K focuses search, Escape clears
    useEffect(() => {
        const onKeyDown = (e) => {
            if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
                e.preventDefault();
                searchInputRef.current?.focus();
            } else if (e.key === 'Escape' && document.activeElement === searchInputRef.current) {
                setQuery('');
                searchInputRef.current?.blur();
            }
        };
        window.addEventListener('keydown', onKeyDown);
        return () => window.removeEventListener('keydown', onKeyDown);
    }, []);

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
            <aside className={`sidebar ${isOpen ? 'open' : ''}`}>
                <div className="sidebar-header">
                    <div className="logo-area">
                        <div className="logo-icon">SR</div>
                        <span className="logo-text">SoftRouter</span>
                    </div>
                    <button className="mobile-close" onClick={toggleSidebar} aria-label="Close navigation">
                        <X size={24} />
                    </button>
                </div>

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

                <nav className="sidebar-nav">
                    {filteredGroups.length === 0 ? (
                        <div className="sidebar-empty">No pages match &ldquo;{query}&rdquo;</div>
                    ) : (
                        filteredGroups.map((group) => {
                            const expanded = isSearching || !!openGroups[group.id] || group.id === activeGroupId;
                            return (
                                <div key={group.id} className="nav-group">
                                    <button
                                        type="button"
                                        className="nav-group-header"
                                        onClick={() => toggleGroup(group.id)}
                                        aria-expanded={expanded}
                                    >
                                        <span>{group.label}</span>
                                        <ChevronDown
                                            size={14}
                                            className={`nav-group-chevron ${expanded ? 'expanded' : ''}`}
                                        />
                                    </button>

                                    {expanded && (
                                        <div className="nav-group-items">
                                            {group.items.map((item) =>
                                                item.external ? (
                                                    <a
                                                        key={item.label}
                                                        href={item.path}
                                                        target="_blank"
                                                        rel="noopener noreferrer"
                                                        className="nav-item external"
                                                    >
                                                        <item.icon size={18} className="nav-icon" />
                                                        <span className="nav-label">{item.label}</span>
                                                        <ExternalLink size={13} className="external-indicator" />
                                                    </a>
                                                ) : (
                                                    <NavLink
                                                        key={item.path}
                                                        to={item.path}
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
                                    )}
                                </div>
                            );
                        })
                    )}
                </nav>

                <div className="sidebar-footer">
                    <button className="logout-btn" onClick={onLogout}>
                        <LogOut size={18} />
                        <span>Sign Out</span>
                    </button>
                    <div className="status-indicator online">
                        <span className="dot"></span>
                        <span>System Online</span>
                    </div>
                </div>
            </aside>

            {isOpen && <div className="sidebar-overlay" onClick={toggleSidebar}></div>}
        </>
    );
};

export default Sidebar;
