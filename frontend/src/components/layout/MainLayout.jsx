import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import Sidebar from './Sidebar';
import { API_ENDPOINTS, authFetch } from '../../apiConfig';
import { Menu, Bell, User } from 'lucide-react';
import './MainLayout.css';

const MainLayout = ({ children, onLogout }) => {
    const [recentAlerts, setRecentAlerts] = useState([]);
    const [alertsLoading, setAlertsLoading] = useState(true);
    const [showAlerts, setShowAlerts] = useState(false);
    const [sidebarOpen, setSidebarOpen] = useState(false);
    const [sidebarCollapsed, setSidebarCollapsed] = useState(() => {
        try {
            return localStorage.getItem('sr_sidebar_collapsed') === 'true';
        } catch {
            return false;
        }
    });

    const toggleSidebarCollapsed = () => {
        setSidebarCollapsed((prev) => {
            const next = !prev;
            try {
                localStorage.setItem('sr_sidebar_collapsed', String(next));
            } catch {
                // Ignore storage errors
            }
            return next;
        });
    };
    const [provisioning, setProvisioning] = useState(false);
    const [netCheckpoint, setNetCheckpoint] = useState(null);
    const currentUser = localStorage.getItem('sr_user') || 'Admin';
    const navigate = useNavigate();

    useEffect(() => {
        authFetch(API_ENDPOINTS.FIREWALL_STATUS)
            .then(r => (r.ok ? r.json() : null))
            .then(d => setProvisioning(!!(d && d.provisioning_mode)))
            .catch(() => {});
    }, []);

    useEffect(() => {
        const fetchCheckpoint = () => {
            authFetch('/api/network/checkpoint')
                .then(r => (r.ok ? r.json() : null))
                .then(d => setNetCheckpoint(d && d.pending ? d : null))
                .catch(() => {});
        };
        fetchCheckpoint();
        window.addEventListener('sr-network-checkpoint', fetchCheckpoint);
        const timer = setInterval(() => {
            setNetCheckpoint(prev => {
                if (!prev || !prev.pending) return null;
                if (prev.seconds_remaining <= 1) return null;
                return { ...prev, seconds_remaining: prev.seconds_remaining - 1 };
            });
        }, 1000);
        return () => {
            window.removeEventListener('sr-network-checkpoint', fetchCheckpoint);
            clearInterval(timer);
        };
    }, []);

    const confirmNetCheckpoint = async () => {
        const res = await authFetch('/api/network/confirm', { method: 'POST' });
        if (res.ok) setNetCheckpoint(null);
    };

    const rollbackNetCheckpoint = async () => {
        const res = await authFetch('/api/network/rollback', { method: 'POST' });
        if (res.ok) {
            setNetCheckpoint(null);
            window.location.reload();
        }
    };

    const lockDownNow = async () => {
        const res = await authFetch('/api/system/lockdown', { method: 'POST', body: JSON.stringify({}) });
        if (res.ok) setProvisioning(false);
    };

    useEffect(() => {
        const fetchAlerts = async () => {
            try {
                const res = await authFetch(API_ENDPOINTS.SECURITY_ALERTS);
                if (res.ok) {
                    const data = await res.json();
                    // Sort by timestamp descending (newest first)
                    const sorted = (data || []).reverse();
                    setRecentAlerts(sorted);
                }
            } catch (err) {
                console.error("Failed to fetch alerts", err);
            } finally {
                setAlertsLoading(false);
            }
        };

        fetchAlerts();
        // Poll every 30 seconds
        const interval = setInterval(fetchAlerts, 30000);
        return () => clearInterval(interval);
    }, []);

    // Count high severity alerts (Severity 1 or 2)
    const highSeverityCount = recentAlerts.filter(a => a.severity <= 2).length;

    return (
        <div className={`layout-container ${sidebarCollapsed ? 'sidebar-collapsed' : ''}`}>
            <Sidebar
                isOpen={sidebarOpen}
                toggleSidebar={() => setSidebarOpen(!sidebarOpen)}
                isCollapsed={sidebarCollapsed}
                toggleCollapsed={toggleSidebarCollapsed}
                onLogout={onLogout}
            />

            <main className="main-wrapper">
                <header className="top-header">
                    <button className="menu-btn" onClick={() => setSidebarOpen(true)}>
                        <Menu size={24} />
                    </button>

                    <div className="header-title">
                        {/* Dynamic title could go here */}
                        <h1>Overview</h1>
                    </div>

                    <div className="header-actions">
                        <div
                            className="alerts-wrapper"
                            onMouseEnter={() => setShowAlerts(true)}
                            onMouseLeave={() => setShowAlerts(false)}
                        >
                            <button className="icon-btn" onClick={() => navigate('/security')}>
                                <Bell size={20} />
                                {highSeverityCount > 0 && <span className="badge">{highSeverityCount}</span>}
                            </button>

                            {/* Alerts Tooltip / Comment Bubble */}
                            {showAlerts && (
                                <div className="alerts-dropdown">
                                    <div className="dropdown-header">
                                        <strong>Recent Security Alerts</strong>
                                    </div>
                                    <div className="dropdown-content">
                                        {alertsLoading ? (
                                            <div className="dropdown-item">Loading...</div>
                                        ) : recentAlerts.length === 0 ? (
                                            <div className="dropdown-item">No recent alerts ✅</div>
                                        ) : (
                                            recentAlerts.slice(0, 5).map((alert, idx) => (
                                                <div key={idx} className="dropdown-item alert-preview">
                                                    <span className={`severity-dot sev-${alert.severity}`}></span>
                                                    <div className="alert-text">
                                                        <span className="alert-sig">{alert.signature}</span>
                                                        <span className="alert-time">{new Date(alert.timestamp).toLocaleTimeString()}</span>
                                                    </div>
                                                </div>
                                            ))
                                        )}
                                    </div>
                                    <div className="dropdown-footer">
                                        <span>Click bell to view all details</span>
                                    </div>
                                </div>
                            )}
                        </div>

                        <div className="user-profile" onClick={onLogout} title="Click to Logout">
                            <div className="user-info">
                                <span className="username">Administrator - {currentUser}</span>
                            </div>
                            <div className="avatar">{currentUser.charAt(0).toUpperCase()}</div>
                        </div>
                    </div>
                </header>

                <div className="content-area">
                    {netCheckpoint && netCheckpoint.pending && (
                        <div className="alert alert-info d-flex justify-content-between align-items-center" role="alert">
                            <span>
                                <strong>Network Rollback Guard ({netCheckpoint.seconds_remaining}s):</strong>{' '}
                                {netCheckpoint.description || 'Confirm your network changes or they will auto-revert.'}
                            </span>
                            <div className="d-flex gap-2 ms-3">
                                <button className="btn btn-sm btn-success" onClick={confirmNetCheckpoint}>Confirm</button>
                                <button className="btn btn-sm btn-outline-danger" onClick={rollbackNetCheckpoint}>Rollback Now</button>
                            </div>
                        </div>
                    )}
                    {provisioning && (
                        <div className="alert alert-warning d-flex justify-content-between align-items-center" role="alert">
                            <span>
                                <strong>Provisioning mode:</strong> SSH and DNS are currently reachable from the internet-facing
                                interface. This closes automatically, but you can lock it down now.
                            </span>
                            <button className="btn btn-sm btn-warning ms-3" onClick={lockDownNow}>Lock down now</button>
                        </div>
                    )}
                    {children}
                </div>
            </main>
        </div>
    );
};

export default MainLayout;
