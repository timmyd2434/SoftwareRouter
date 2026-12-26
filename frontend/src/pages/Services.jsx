import React, { useEffect, useState } from 'react';
import { Server, CheckCircle, XCircle, Power, RotateCw, AlertCircle } from 'lucide-react';
import './Services.css';
import { API_ENDPOINTS, authFetch, readApiError } from '../apiConfig';
import { useNotify } from '../components/FeedbackContext';
import { usePolling } from '../hooks/usePolling';

const Services = () => {
    const notify = useNotify();
    const [services, setServices] = useState([]);
    const [loading, setLoading] = useState(true);
    const [actionLoading, setActionLoading] = useState({});

    const fetchServices = () => {
        setLoading(true);
        authFetch(API_ENDPOINTS.SERVICES)
            .then(res => res.json())
            .then(data => {
                setServices(data);
                setLoading(false);
            })
            .catch(err => {
                console.error(err);
                setLoading(false);
            });
    };

    const handleServiceAction = async (serviceName, displayName, action) => {
        if (!serviceName) {
            notify('Unknown service ID for ' + displayName, 'danger');
            return;
        }

        // Set loading state for this specific service
        setActionLoading(prev => ({ ...prev, [displayName]: action }));

        try {
            const res = await authFetch(API_ENDPOINTS.SERVICES_CONTROL, {
                method: 'POST',
                body: JSON.stringify({ serviceName, action })
            });

            if (res.ok) {
                await res.json();
                // Wait a moment for systemd to update, then refresh
                setTimeout(() => {
                    fetchServices();
                    setActionLoading(prev => ({ ...prev, [displayName]: null }));
                }, 1000);
            } else {
                const detail = await readApiError(res, `Failed to ${action} ${displayName}`);
                console.error('Service action failed:', detail);

                if (detail.includes('failed because the control process exited')) {
                    notify(`Failed to ${action} ${displayName}. Check systemctl status ${serviceName} or journalctl -xeu ${serviceName}.`, 'danger');
                } else {
                    notify(`Action failed: ${detail}`, 'danger');
                }
                setActionLoading(prev => ({ ...prev, [displayName]: null }));
            }
        } catch (err) {
            console.error(err);
            notify(`Network error: ${err.message}`, 'danger');
            setActionLoading(prev => ({ ...prev, [displayName]: null }));
        }
    };

    usePolling(fetchServices, 10000);

    return (
        <div className="services-container">
            <div className="section-header">
                <div>
                    <h2>System Services</h2>
                    <span className="subtitle">Manage DHCP, DNS, and VPN modules</span>
                </div>
                <button type="button" className="btn-icon" onClick={fetchServices} title="Refresh Services">
                    <RotateCw size={20} className={loading ? "spin" : ""} />
                </button>
            </div>

            {loading && services.length === 0 ? (
                <div className="loading-state">Loading services...</div>
            ) : (
                <div className="services-grid">
                    {services.filter(svc => svc.name !== "OpenVPN Client").map((svc, idx) => {
                        const isLoading = actionLoading[svc.name];
                        const isRunning = svc.status === 'Running';

                        return (
                            <div key={idx} className="service-card glass-panel">
                                <div className="svc-header">
                                    <div className="svc-icon-wrapper">
                                        <Server size={24} />
                                    </div>
                                    <div className="svc-info">
                                        <h3>{svc.name}</h3>
                                        {svc.version !== '-' && <span className="svc-version">v{svc.version}</span>}
                                    </div>
                                </div>

                                <div className="svc-status-row">
                                    <div className={`status-pill ${svc.status.toLowerCase()}`}>
                                        {isRunning ? <CheckCircle size={14} /> : <XCircle size={14} />}
                                        {svc.status}
                                    </div>
                                    {svc.uptime !== '-' && <span className="uptime">{svc.uptime}</span>}
                                </div>

                                <div className="svc-controls">
                                    <button
                                        type="button"
                                        className={`btn btn-sm ${isRunning ? 'btn-outline-danger' : 'btn-success'}`}
                                        onClick={() => handleServiceAction(svc.service_id, svc.name, isRunning ? 'stop' : 'start')}
                                        disabled={isLoading}
                                    >
                                        {isLoading === 'start' || isLoading === 'stop' ? (
                                            <RotateCw size={16} className="spin" />
                                        ) : (
                                            <Power size={16} />
                                        )}
                                        {isLoading === 'start' && 'Starting...'}
                                        {isLoading === 'stop' && 'Stopping...'}
                                        {!isLoading && (isRunning ? 'Stop' : 'Start')}
                                    </button>
                                    <button
                                        type="button"
                                        className="btn-icon bordered"
                                        onClick={() => handleServiceAction(svc.service_id, svc.name, 'restart')}
                                        disabled={isLoading || !isRunning}
                                        title="Restart Service"
                                    >
                                        {isLoading === 'restart' ? (
                                            <RotateCw size={16} className="spin" />
                                        ) : (
                                            <RotateCw size={16} />
                                        )}
                                    </button>
                                </div>

                                {isLoading && (
                                    <div className="action-indicator">
                                        <AlertCircle size={14} />
                                        Performing {isLoading}...
                                    </div>
                                )}
                            </div>
                        );
                    })}
                </div>
            )}

            <div className="section-header mt-6">
                <div>
                    <h2>UPnP & NAT-PMP Configuration</h2>
                    <span className="subtitle">Automatically configure port forwarding for compatible devices</span>
                </div>
            </div>
            
            <div className="glass-panel upnp-config-panel">
                <UPnPConfig />
            </div>

        </div>
    );
};

// UPnP Configuration Component
const UPnPConfig = () => {
    const notify = useNotify();
    const [config, setConfig] = useState(null);
    const [loading, setLoading] = useState(true);
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState(null);

    useEffect(() => {
        authFetch(API_ENDPOINTS.UPNP_CONFIG)
            .then(res => {
                if (!res.ok) throw new Error(`Server returned ${res.status}`);
                return res.json();
            })
            .then(data => {
                setConfig(data);
                setLoading(false);
            })
            .catch(err => {
                console.error('UPnP config load failed:', err);
                setError(err.message);
                setLoading(false);
            });
    }, []);

    const handleSave = async () => {
        setSaving(true);
        try {
            const res = await authFetch(API_ENDPOINTS.UPNP_CONFIG, {
                method: 'POST',
                body: JSON.stringify(config)
            });
            if (res.ok) {
                notify('UPnP configuration saved', 'success');
            } else {
                const detail = await readApiError(res, 'Failed to save config');
                notify('Failed to save config: ' + detail, 'danger');
            }
        } catch (err) {
            notify('Failed to save config: ' + err.message, 'danger');
        }
        setSaving(false);
    };

    if (loading) return <div className="panel-body">Loading UPnP settings...</div>;
    if (error) return <div className="panel-body text-danger">Failed to load UPnP settings: {error}</div>;
    if (!config) return <div className="panel-body">No UPnP configuration found.</div>;

    return (
        <div className="panel-body">
            <div className="flex-center flex-wrap gap-md mb-6">
                <label className="checkbox-label">
                    <span className="switch switch-sm">
                        <input
                            type="checkbox"
                            checked={config.enabled}
                            onChange={(e) => setConfig({ ...config, enabled: e.target.checked })}
                        />
                        <span className="slider"></span>
                    </span>
                    <span>Enable UPnP Service Node</span>
                </label>
                
                {config.enabled && (
                    <>
                        <label className="checkbox-label">
                            <input
                                type="checkbox"
                                checked={config.enable_upnp}
                                onChange={(e) => setConfig({ ...config, enable_upnp: e.target.checked })}
                            />
                            <span>Allow UPnP Port Mapping</span>
                        </label>
                        <label className="checkbox-label">
                            <input
                                type="checkbox"
                                checked={config.enable_nat_pmp}
                                onChange={(e) => setConfig({ ...config, enable_nat_pmp: e.target.checked })}
                            />
                            <span>Allow NAT-PMP Mapping</span>
                        </label>
                        <label className="checkbox-label">
                            <input
                                type="checkbox"
                                checked={config.secure_mode}
                                onChange={(e) => setConfig({ ...config, secure_mode: e.target.checked })}
                            />
                            <span>Secure Mode (Only requesting IP)</span>
                        </label>
                    </>
                )}
            </div>
            
            <button type="button" className="btn btn-primary" onClick={handleSave} disabled={saving}>
                {saving ? 'Saving & Restarting...' : 'Save & Apply Configuration'}
            </button>
        </div>
    );
};

export default Services;
