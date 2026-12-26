import React, { useState, useEffect } from 'react';
import {
    Globe, Plus, Download, Trash2, Calendar, User, Shield,
    RefreshCw, AlertCircle, CheckCircle, Loader2, X, Copy,
    Upload, Power, Network, Lock
} from 'lucide-react';
import QRCode from 'react-qr-code';
import { API_ENDPOINTS, authFetch, readApiError } from '../apiConfig';
import { useConfirm, useNotify } from '../components/FeedbackContext';
import { usePolling } from '../hooks/usePolling';
import Modal from '../components/Modal';
import DDNSTab from './remote-access/DDNSTab';
import RemoteAccessModals from './remote-access/RemoteAccessModals';
import './RemoteAccess.css';

const RemoteAccess = () => {
    const [activeTab, setActiveTab] = useState('server');

    // --- Server (WireGuard) State ---
    const [clients, setClients] = useState([]);
    const [loading, setLoading] = useState(true);
    const [showModal, setShowModal] = useState(false);
    const [showQR, setShowQR] = useState(null);
    const [newClientName, setNewClientName] = useState('');
    const [message, setMessage] = useState({ type: '', text: '' });
    const [generating, setGenerating] = useState(false);

    // --- Client (OpenVPN/PIA) State ---
    const [clientStatus, setClientStatus] = useState({ connected: false, ip_address: '---', uptime: '---' });
    const [policies, setPolicies] = useState([]);
    const [configUpload, setConfigUpload] = useState({ username: '', password: '', file: null });
    const [newPolicyIP, setNewPolicyIP] = useState('');
    const [uploading, setUploading] = useState(false);
    const [refreshingClient, setRefreshingClient] = useState(false);

    // --- OpenVPN Server State ---
    const [ovpnStatus, setOvpnStatus] = useState({ installed: false, running: false, client_count: 0 });
    const [ovpnClients, setOvpnClients] = useState([]);
    const [loadingOvpn, setLoadingOvpn] = useState(false);
    const [newOvpnClientName, setNewOvpnClientName] = useState('');
    const [showOvpnModal, setShowOvpnModal] = useState(false);

    // --- VPN Endpoint Configuration State ---
    const [vpnEndpoint, setVpnEndpoint] = useState({ endpoint: '', endpoint_type: 'auto', dns: '' });
    const [testingEndpoint, setTestingEndpoint] = useState(false);
    const [endpointResult, setEndpointResult] = useState(null);
    const [savingConfig, setSavingConfig] = useState(false);

    // --- Cloudflare DDNS State ---
    const [ddnsConfig, setDdnsConfig] = useState({
        enabled: false,
        provider: 'cloudflare',
        api_token: '',
        zone_id: '',
        record_name: '',
        proxied: false,
        ttl: 1,
        interval_minutes: 5,
        sync_vpn_endpoint: true,
        last_ip: '',
        last_updated: '',
        last_status: '',
        last_error: ''
    });
    const [savingDdns, setSavingDdns] = useState(false);
    const [syncingDdns, setSyncingDdns] = useState(false);
    const [verifyingDdns, setVerifyingDdns] = useState(false);
    const confirm = useConfirm();
    const notify = useNotify();

    useEffect(() => {
        if (activeTab === 'server') {
            fetchClients();
        } else if (activeTab === 'openvpn-server') {
            fetchOvpnServerData();
        } else if (activeTab === 'ddns') {
            fetchDDNSConfig();
        } else {
            fetchPolicies();
        }
    // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [activeTab]);

    usePolling(() => fetchClientStatus(), 5000, {
        enabled: activeTab !== 'server' && activeTab !== 'openvpn-server' && activeTab !== 'ddns'
    });

    const fetchDDNSConfig = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.DDNS_CONFIG);
            if (res.ok) {
                const data = await res.json();
                setDdnsConfig(data);
            }
        } catch (err) {
            console.error('Failed to load DDNS config', err);
        }
    };

    const handleSaveDDNS = async (e) => {
        e.preventDefault();
        setSavingDdns(true);
        setMessage({ type: '', text: '' });
        try {
            const res = await authFetch(API_ENDPOINTS.DDNS_CONFIG, {
                method: 'POST',
                body: JSON.stringify(ddnsConfig)
            });
            if (res.ok) {
                const data = await res.json();
                setDdnsConfig(data);
                setMessage({ type: 'success', text: 'Cloudflare DDNS configuration saved.' });
            } else {
                setMessage({ type: 'error', text: await readApiError(res, 'Failed to save DDNS configuration.') });
            }
        } catch {
            setMessage({ type: 'error', text: 'Network error saving DDNS configuration.' });
        } finally {
            setSavingDdns(false);
        }
    };

    const handleVerifyDDNS = async () => {
        setVerifyingDdns(true);
        setMessage({ type: '', text: '' });
        try {
            const res = await authFetch(API_ENDPOINTS.DDNS_VERIFY, {
                method: 'POST',
                body: JSON.stringify({
                    api_token: ddnsConfig.api_token,
                    account_id: ddnsConfig.zone_id,
                })
            });
            const data = await res.json();
            if (res.ok && data.valid) {
                setMessage({ type: 'success', text: `Cloudflare token is valid (status: ${data.status || 'active'}).` });
            } else {
                setMessage({ type: 'error', text: data.message || 'Cloudflare token verification failed.' });
            }
        } catch {
            setMessage({ type: 'error', text: 'Network error verifying Cloudflare token.' });
        } finally {
            setVerifyingDdns(false);
        }
    };

    const handleSyncDDNS = async () => {
        setSyncingDdns(true);
        setMessage({ type: '', text: '' });
        try {
            // Persist any unsaved form edits before syncing
            const saveRes = await authFetch(API_ENDPOINTS.DDNS_CONFIG, {
                method: 'POST',
                body: JSON.stringify(ddnsConfig)
            });
            if (!saveRes.ok) {
                setMessage({ type: 'error', text: await readApiError(saveRes, 'Failed to save DDNS configuration before sync.') });
                return;
            }
            const res = await authFetch(API_ENDPOINTS.DDNS_SYNC, { method: 'POST' });
            const data = await res.json();
            if (res.ok) {
                setDdnsConfig(data);
                setMessage({ type: 'success', text: `DDNS synced! Record ${data.record_name} -> ${data.last_ip}` });
            } else {
                setMessage({ type: 'error', text: data.message || 'DDNS sync failed.' });
                fetchDDNSConfig();
            }
        } catch {
            setMessage({ type: 'error', text: 'Network error syncing DDNS.' });
        } finally {
            setSyncingDdns(false);
        }
    };

    // --- OpenVPN Server Handlers ---
    const fetchOvpnServerData = async () => {
        setLoadingOvpn(true);
        try {
            const res = await authFetch(API_ENDPOINTS.OVPN_SERVER_STATUS);
            if (res.ok) {
                const status = await res.json();
                setOvpnStatus(status);
                if (status.installed) {
                    fetchOvpnClients();
                }
            }
        } catch (err) { console.error(err); }
        finally { setLoadingOvpn(false); }
    };

    const fetchOvpnClients = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.OVPN_SERVER_CLIENTS);
            if (res.ok) setOvpnClients(await res.json() || []);
        } catch (err) { console.error(err); }
    };

    const handleSetupOvpn = async () => {
        if (!(await confirm('This will initialize the PKI and generate certificates. It may take a minute. Continue?'))) return;
        setLoadingOvpn(true);
        try {
            const res = await authFetch(API_ENDPOINTS.OVPN_SERVER_SETUP, { method: 'POST' });
            if (res.ok) {
                notify('OpenVPN server setup complete!', 'success');
                fetchOvpnServerData();
            } else {
                notify(await readApiError(res, 'Setup failed. Check logs.'), 'danger');
            }
        } catch { notify('Network error', 'danger'); }
        finally { setLoadingOvpn(false); }
    };

    const handleAddOvpnClient = async (e) => {
        e.preventDefault();
        setGenerating(true);
        try {
            const res = await authFetch(API_ENDPOINTS.OVPN_SERVER_CLIENTS, {
                method: 'POST',
                body: JSON.stringify({ name: newOvpnClientName })
            });
            if (res.ok) {
                setShowOvpnModal(false);
                setNewOvpnClientName('');
                fetchOvpnClients();
                fetchOvpnServerData(); // Update count
                notify('Client generated successfully!', 'success');
            } else { notify(await readApiError(res, 'Failed to generate client'), 'danger'); }
        } catch { notify('Network error generating client', 'danger'); }
        finally { setGenerating(false); }
    };

    const handleRevokeOvpnClient = async (name) => {
        if (!(await confirm(`Revoke certificate for ${name}?`))) return;
        try {
            const res = await authFetch(`${API_ENDPOINTS.OVPN_SERVER_CLIENTS}?name=${encodeURIComponent(name)}`, { method: 'DELETE' });
            if (res.ok) {
                fetchOvpnClients();
                notify(`Revoked certificate for ${name}`, 'success');
            } else {
                notify(await readApiError(res, 'Error revoking certificate'), 'danger');
            }
        } catch { notify('Error revoking certificate', 'danger'); }
    };

    const handleDownloadOvpn = async (name) => {
        try {
            const res = await authFetch(`${API_ENDPOINTS.OVPN_SERVER_DOWNLOAD}?name=${encodeURIComponent(name)}`);
            if (res.ok) {
                const blob = await res.blob();
                const url = window.URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `${name}.ovpn`;
                document.body.appendChild(a);
                a.click();
                a.remove();
                window.URL.revokeObjectURL(url);
            } else {
                notify(await readApiError(res, 'Failed to download configuration'), 'danger');
            }
        } catch (err) {
            console.error(err);
            notify('Error downloading configuration', 'danger');
        }
    };

    const handleTestEndpoint = async () => {
        setTestingEndpoint(true);
        setEndpointResult(null);
        try {
            const res = await authFetch(API_ENDPOINTS.VPN_ENDPOINT);
            if (res.ok) {
                const data = await res.json();
                setEndpointResult(data);
            }
        } catch {
            setEndpointResult({ success: false, error: 'Network error' });
        } finally {
            setTestingEndpoint(false);
        }
    };

    const handleSaveEndpointConfig = async () => {
        setSavingConfig(true);
        setMessage({ type: '', text: '' });
        try {
            const configRes = await authFetch(API_ENDPOINTS.CONFIG);
            if (!configRes.ok) {
                throw new Error('Failed to load existing router config');
            }
            const config = await configRes.json();

            config.vpn_server = {
                ...(config.vpn_server || {}),
                endpoint: vpnEndpoint.endpoint.trim(),
                endpoint_type: vpnEndpoint.endpoint_type,
                dns: vpnEndpoint.dns.trim(),
                port: config.vpn_server?.port || 1194,
                protocol: config.vpn_server?.protocol || 'udp'
            };

            const res = await authFetch(API_ENDPOINTS.CONFIG, {
                method: 'POST',
                body: JSON.stringify(config)
            });

            if (res.ok) {
                setMessage({ type: 'success', text: 'VPN endpoint & DNS configuration saved.' });
                handleTestEndpoint();
            } else {
                setEndpointResult({ success: false, error: await readApiError(res, 'Failed to save configuration') });
            }
        } catch (err) {
            setEndpointResult({ success: false, error: err.message });
        } finally {
            setSavingConfig(false);
        }
    };

    // Load current VPN endpoint & WireGuard DNS configuration
    useEffect(() => {
        if (activeTab === 'server' || activeTab === 'openvpn-server') {
            authFetch(API_ENDPOINTS.CONFIG)
                .then(r => (r.ok ? r.json() : null))
                .then(config => {
                    if (config?.vpn_server) {
                        setVpnEndpoint({
                            endpoint: config.vpn_server.endpoint || '',
                            endpoint_type: config.vpn_server.endpoint_type || 'auto',
                            dns: config.vpn_server.dns || ''
                        });
                    }
                })
                .catch(err => console.error('Failed to load config:', err));
        }
    }, [activeTab]);

    const renderEndpointConfigCard = (tabKey, isWireGuard) => (
        <div className="info-card glass-panel">
            <h3>{isWireGuard ? 'Endpoint & DNS Configuration' : 'VPN Endpoint Configuration'}</h3>
            <div className="config-form">
                <div className="form-group">
                    <label htmlFor={`vpn-endpoint-type-${tabKey}`}>Endpoint Type</label>
                    <select
                        id={`vpn-endpoint-type-${tabKey}`}
                        value={vpnEndpoint.endpoint_type}
                        onChange={e => setVpnEndpoint({ ...vpnEndpoint, endpoint_type: e.target.value })}
                        className="form-select"
                    >
                        <option value="auto">Auto-detect Public IPv4 (ifconfig.me)</option>
                        <option value="ip">Static IPv4 Address</option>
                        <option value="hostname">Hostname / DDNS</option>
                    </select>
                </div>

                {vpnEndpoint.endpoint_type !== 'auto' && (
                    <div className="form-group">
                        <label htmlFor={`vpn-endpoint-host-${tabKey}`}>
                            {vpnEndpoint.endpoint_type === 'ip' ? 'Static IPv4 Address' : 'Hostname (DDNS)'}
                        </label>
                        <input
                            id={`vpn-endpoint-host-${tabKey}`}
                            className="form-input"
                            type="text"
                            autoCorrect="off"
                            autoCapitalize="none"
                            spellCheck={false}
                            placeholder={vpnEndpoint.endpoint_type === 'ip' ? '203.0.113.42' : 'vpn.example.com'}
                            value={vpnEndpoint.endpoint}
                            onChange={e => setVpnEndpoint({ ...vpnEndpoint, endpoint: e.target.value })}
                        />
                    </div>
                )}

                {isWireGuard && (
                    <div className="form-group">
                        <label htmlFor={`vpn-wg-dns-${tabKey}`}>Client DNS Server (IPv4)</label>
                        <input
                            id={`vpn-wg-dns-${tabKey}`}
                            className="form-input"
                            type="text"
                            autoCorrect="off"
                            autoCapitalize="none"
                            spellCheck={false}
                            placeholder="Auto (Router LAN IP, e.g. 192.168.1.1)"
                            value={vpnEndpoint.dns}
                            onChange={e => setVpnEndpoint({ ...vpnEndpoint, dns: e.target.value })}
                        />
                    </div>
                )}

                <div className="endpoint-actions">
                    <button
                        type="button"
                        className="btn btn-secondary"
                        onClick={handleTestEndpoint}
                        disabled={testingEndpoint}
                    >
                        {testingEndpoint ? <Loader2 className="spin" size={14} /> : <RefreshCw size={14} />}
                        Test Endpoint
                    </button>
                    <button
                        type="button"
                        className="btn btn-primary"
                        onClick={handleSaveEndpointConfig}
                        disabled={savingConfig}
                    >
                        {savingConfig ? <Loader2 className="spin" size={14} /> : <CheckCircle size={14} />}
                        Save Configuration
                    </button>
                </div>

                {endpointResult && (
                    <div className={`alert endpoint-result ${endpointResult.success ? 'alert-success' : 'alert-danger'}`}>
                        {endpointResult.success ? (
                            <>
                                <CheckCircle size={16} />
                                <div className="endpoint-result-lines">
                                    <span><strong>Resolved Endpoint:</strong> {endpointResult.endpoint}</span>
                                    {endpointResult.dns && (
                                        <span><strong>WireGuard DNS:</strong> {endpointResult.dns}</span>
                                    )}
                                </div>
                            </>
                        ) : (
                            <>
                                <AlertCircle size={16} />
                                <span><strong>Error:</strong> {endpointResult.error}</span>
                            </>
                        )}
                    </div>
                )}

                <p className="form-hint">
                    <small>
                        {isWireGuard
                            ? 'Auto mode detects your public IPv4 address for Endpoint and uses the router LAN IP (fallback 10.8.0.1) for DNS. Re-download existing peer configs after changing.'
                            : 'This endpoint will be used in generated .ovpn client configurations.'}
                        {vpnEndpoint.endpoint_type === 'auto' && ' Auto-detect may take a few seconds.'}
                    </small>
                </p>
            </div>
        </div>
    );

    // --- Server Handlers ---
    const fetchClients = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.VPN_CLIENTS);
            if (res.ok) setClients(await res.json() || []);
        } catch (err) { console.error(err); }
        finally { setLoading(false); }
    };

    const handleAddClient = async (e) => {
        e.preventDefault();
        setGenerating(true);
        setMessage({ type: '', text: '' });
        try {
            const res = await authFetch(API_ENDPOINTS.VPN_CLIENTS, {
                method: 'POST',
                body: JSON.stringify({ name: newClientName })
            });
            if (res.ok) {
                const result = await res.json();
                setMessage(result.warning
                    ? { type: 'error', text: result.warning }
                    : { type: 'success', text: `Profile for ${newClientName} generated. Import it into the WireGuard app as-is.` });
                setNewClientName('');
                setShowModal(false);
                setShowQR({ name: newClientName, config: result.config });
                fetchClients();
            } else {
                setMessage({ type: 'error', text: await readApiError(res, 'Failed to generate profile.') });
            }
        } catch { setMessage({ type: 'error', text: 'Network error' }); }
        finally { setGenerating(false); }
    };

    const handleDeleteClient = async (name) => {
        if (!(await confirm(`Revoke access for ${name}?`))) return;
        try {
            const res = await authFetch(`${API_ENDPOINTS.VPN_CLIENTS}?name=${encodeURIComponent(name)}`, { method: 'DELETE' });
            if (res.ok) { fetchClients(); setMessage({ type: 'success', text: 'Access revoked.' }); }
        } catch { setMessage({ type: 'error', text: 'Failed to delete.' }); }
    };

    const handleDownload = async (name) => {
        try {
            const res = await authFetch(`${API_ENDPOINTS.VPN_DOWNLOAD}?name=${encodeURIComponent(name)}`);
            if (res.ok) {
                const blob = await res.blob();
                const url = window.URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `${name}.conf`;
                document.body.appendChild(a);
                a.click();
                a.remove();
                window.URL.revokeObjectURL(url);
            } else {
                notify(await readApiError(res, 'Failed to download configuration'), 'danger');
            }
        } catch (err) {
            console.error(err);
            notify('Error downloading configuration', 'danger');
        }
    };

    // --- Client Handlers ---
    const fetchClientStatus = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.VPN_CLIENT_STATUS);
            if (res.ok) setClientStatus(await res.json());
        } catch (err) { console.error(err); }
    };

    const fetchPolicies = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.VPN_CLIENT_POLICIES);
            if (res.ok) setPolicies(await res.json() || []);
        } catch (err) { console.error(err); }
    };

    const handleClientControl = async (action) => {
        setRefreshingClient(true);
        try {
            await authFetch(API_ENDPOINTS.VPN_CLIENT_CONTROL, {
                method: 'POST',
                body: JSON.stringify({ action })
            });
            setTimeout(fetchClientStatus, 2000); // Wait for service to react
        } catch { notify('Action failed', 'danger'); }
        finally { setRefreshingClient(false); }
    };

    const handleConfigUpload = async (e) => {
        e.preventDefault();
        if (!configUpload.file || !configUpload.username || !configUpload.password) {
            notify('Please fill in all fields', 'warning');
            return;
        }

        setUploading(true);
        const formData = new FormData();
        formData.append('username', configUpload.username);
        formData.append('password', configUpload.password);
        formData.append('config', configUpload.file);

        try {
            const res = await authFetch(API_ENDPOINTS.VPN_CLIENT_CONFIG, {
                method: 'POST',
                // Don't set Content-Type, browser sets it for FormData
                headers: {},
                body: formData
            });
            if (res.ok) {
                notify('Configuration uploaded successfully!', 'success');
                setConfigUpload({ username: '', password: '', file: null });
            } else {
                notify(await readApiError(res, 'Upload failed.'), 'danger');
            }
        } catch { notify('Upload error', 'danger'); }
        finally { setUploading(false); }
    };

    const handleAddPolicy = async (e) => {
        e.preventDefault();
        try {
            const res = await authFetch(API_ENDPOINTS.VPN_CLIENT_POLICIES, {
                method: 'POST',
                body: JSON.stringify({ source_ip: newPolicyIP, description: 'Manual Rule' })
            });
            if (res.ok) {
                setPolicies(await res.json());
                setNewPolicyIP('');
                notify('Routing policy added', 'success');
            } else {
                notify(await readApiError(res, 'Failed to add policy (duplicate?)'), 'danger');
            }
        } catch { notify('Error adding policy', 'danger'); }
    };

    const handleDeletePolicy = async (ip) => {
        if (!(await confirm(`Remove routing rule for ${ip}?`))) return;
        try {
            const res = await authFetch(`${API_ENDPOINTS.VPN_CLIENT_POLICIES}?ip=${encodeURIComponent(ip)}`, { method: 'DELETE' });
            if (res.ok) setPolicies(await res.json());
        } catch { notify('Error deleting policy', 'danger'); }
    };

    const copyToClipboard = (text) => {
        navigator.clipboard.writeText(text);
        notify('Copied to clipboard', 'success');
    };

    return (
        <div className="vpn-container">
            <div className="section-header">
                <div>
                    <h2>Remote Access Hub 🌐</h2>
                    <span className="subtitle">Manage secure connections (Server & Client)</span>
                </div>
            </div>

            <div className="tabs">
                <button
                    type="button"
                    className={`tab-btn ${activeTab === 'server' ? 'active' : ''}`}
                    onClick={() => setActiveTab('server')}
                >
                    <Shield size={18} /> WireGuard Server
                </button>
                <button
                    type="button"
                    className={`tab-btn ${activeTab === 'openvpn-server' ? 'active' : ''}`}
                    onClick={() => setActiveTab('openvpn-server')}
                >
                    <Shield size={18} /> OpenVPN Server
                </button>
                <button
                    type="button"
                    className={`tab-btn ${activeTab === 'client' ? 'active' : ''}`}
                    onClick={() => setActiveTab('client')}
                >
                    <Globe size={18} /> OpenVPN Client
                </button>
                <button
                    type="button"
                    className={`tab-btn ${activeTab === 'ddns' ? 'active' : ''}`}
                    onClick={() => setActiveTab('ddns')}
                >
                    <RefreshCw size={18} /> Dynamic DNS
                </button>
            </div>

            {message.text && (
                <div className={`alert ${message.type === 'success' ? 'alert-success' : 'alert-danger'}`}>
                    {message.type === 'success' ? <CheckCircle size={18} /> : <AlertCircle size={18} />}
                    {message.text}
                </div>
            )}

            {activeTab === 'server' ? (
                // --- SERVER TAB CONTENT ---
                <div className="vpn-grid">
                    <div className="clients-section glass-panel">
                        <div className="card-header">
                            <h3>Connected Peers</h3>
                            <button type="button" className="btn btn-sm btn-secondary" onClick={() => setShowModal(true)}>
                                <Plus size={16} /> Add Peer
                            </button>
                        </div>

                        {loading ? <div className="loading-state"><Loader2 className="spin" /></div> :
                            clients.length === 0 ? (
                                <div className="empty-state">
                                    <Shield size={48} />
                                    <p>No active peers.</p>
                                </div>
                            ) : (
                                <div className="client-list">
                                    {clients.map(client => (
                                        <div key={client.name} className="client-item">
                                            <div className="client-info">
                                                <div className="client-avatar">{client.name.charAt(0).toUpperCase()}</div>
                                                <div className="client-details">
                                                    <strong>{client.name}</strong>
                                                    <span>{new Date(client.created_at).toLocaleDateString()}</span>
                                                </div>
                                            </div>
                                            <div className="client-actions">
                                                <button type="button" className="btn-icon bordered primary" onClick={() => handleDownload(client.name)} title="Download"><Download size={18} /></button>
                                                <button type="button" className="btn-icon bordered danger" onClick={() => handleDeleteClient(client.name)} title="Delete"><Trash2 size={18} /></button>
                                            </div>
                                        </div>
                                    ))}
                                </div>
                            )}
                    </div>

                    <div className="vpn-info-section">
                        <div className="info-card glass-panel status-card">
                            <h3>Server Status</h3>
                            <div className="status-stats">
                                <div className="stat-row"><span>State</span><span className="badge badge-success">Active</span></div>
                                <div className="stat-row"><span>Port</span><strong>51820 (UDP)</strong></div>
                                <div className="stat-row">
                                    <span>Endpoint</span>
                                    <strong>{endpointResult?.endpoint || (vpnEndpoint.endpoint_type === 'auto' ? 'Auto (Public IPv4)' : vpnEndpoint.endpoint || 'Not set')}</strong>
                                </div>
                                <div className="stat-row">
                                    <span>Client DNS</span>
                                    <strong>{endpointResult?.dns || vpnEndpoint.dns || 'Auto (Router LAN IP)'}</strong>
                                </div>
                            </div>
                        </div>

                        {renderEndpointConfigCard('wg', true)}
                    </div>
                </div>
            ) : activeTab === 'openvpn-server' ? (
                // --- OPENVPN SERVER TAB CONTENT ---
                <div className="vpn-grid">
                    {!ovpnStatus.installed ? (
                        <div className="empty-state glass-panel">
                            <Shield size={64} className="icon-blue" />
                            <h3>OpenVPN Server Setup</h3>
                            <p>Initialize the PKI (Public Key Infrastructure) and CA to start.</p>
                            <button type="button" className="btn btn-primary btn-lg" onClick={handleSetupOvpn} disabled={loadingOvpn}>
                                {loadingOvpn ? <Loader2 className="spin" /> : 'Initialize Server & PKI'}
                            </button>
                        </div>
                    ) : (
                        <>
                            <div className="clients-section glass-panel">
                                <div className="card-header">
                                    <h3>OpenVPN Clients</h3>
                                    <button type="button" className="btn btn-sm btn-secondary" onClick={() => setShowOvpnModal(true)}>
                                        <Plus size={16} /> New Client
                                    </button>
                                </div>

                                {ovpnClients.length === 0 ? (
                                    <div className="empty-state">
                                        <p>No certificates issued.</p>
                                    </div>
                                ) : (
                                    <div className="client-list">
                                        {ovpnClients.map(c => (
                                            <div key={c.name} className="client-item">
                                                <div className="client-info">
                                                    <div className="client-avatar">{c.name.charAt(0).toUpperCase()}</div>
                                                    <div className="client-details">
                                                        <strong>{c.name}</strong>
                                                        <span>Expires: {c.expires_at}</span>
                                                    </div>
                                                </div>
                                                <div className="client-actions">
                                                    <button type="button" className="btn-icon bordered primary" onClick={() => handleDownloadOvpn(c.name)} title="Download .ovpn">
                                                        <Download size={18} />
                                                    </button>
                                                    <button type="button" className="btn-icon bordered danger" onClick={() => handleRevokeOvpnClient(c.name)} title="Revoke">
                                                        <Trash2 size={18} />
                                                    </button>
                                                </div>
                                            </div>
                                        ))}
                                    </div>
                                )}
                            </div>

                            <div className="vpn-info-section">
                                <div className="info-card glass-panel status-card">
                                    <h3>Server Status</h3>
                                    <div className="status-stats">
                                        <div className="stat-row">
                                            <span>State</span>
                                            <span className={`badge ${ovpnStatus.running ? 'badge-success' : 'badge-danger'}`}>
                                                {ovpnStatus.running ? 'Running' : 'Stopped'}
                                            </span>
                                        </div>
                                        <div className="stat-row"><span>Port</span><strong>{ovpnStatus.port} ({ovpnStatus.protocol})</strong></div>
                                        <div className="stat-row"><span>Active Certs</span><strong>{ovpnStatus.client_count}</strong></div>
                                    </div>
                                </div>

                                {/* VPN Endpoint Configuration */}
                                {renderEndpointConfigCard('ovpn', false)}
                            </div>
                        </>
                    )}
                </div>
            ) : activeTab === 'client' ? (
                // --- CLIENT TAB CONTENT ---
                <div className="vpn-grid">
                    <div className="vpn-info-section">
                        {/* Status Card */}
                        <div className={`info-card glass-panel status-card ${clientStatus.connected ? 'connected' : ''}`}>
                            <div className="card-header">
                                <h3>Connection Status</h3>
                                {refreshingClient && <Loader2 className="spin" size={16} />}
                            </div>
                            <div className="status-stats">
                                <div className="stat-row">
                                    <span>State</span>
                                    <span className={`badge ${clientStatus.connected ? 'badge-success' : 'badge-danger'}`}>
                                        {clientStatus.connected ? 'Connected' : 'Disconnected'}
                                    </span>
                                </div>
                                <div className="stat-row"><span>Public IP</span><strong>{clientStatus.ip_address}</strong></div>
                                <div className="stat-row"><span>Uptime</span><strong>{clientStatus.uptime}</strong></div>
                            </div>
                            <div className="card-actions">
                                {clientStatus.connected ? (
                                    <button type="button" className="btn btn-outline-danger btn-block" onClick={() => handleClientControl('stop')}>
                                        <Power size={16} /> Disconnect
                                    </button>
                                ) : (
                                    <button type="button" className="btn btn-primary btn-block" onClick={() => handleClientControl('start')}>
                                        <Power size={16} /> Connect VPN
                                    </button>
                                )}
                            </div>
                        </div>

                        {/* Configuration Upload */}
                        <div className="info-card glass-panel">
                            <h3>Configuration (PIA)</h3>
                            <form onSubmit={handleConfigUpload} className="config-form">
                                <div className="form-group">
                                    <label><User size={14} /> Username</label>
                                    <input className="form-input" type="text" placeholder="p1234567" value={configUpload.username} onChange={e => setConfigUpload({ ...configUpload, username: e.target.value })} required />
                                </div>
                                <div className="form-group">
                                    <label><Lock size={14} /> Password</label>
                                    <input className="form-input" type="password" placeholder="••••••••" value={configUpload.password} onChange={e => setConfigUpload({ ...configUpload, password: e.target.value })} required />
                                </div>
                                <div className="form-group">
                                    <label><Upload size={14} /> .ovpn Config</label>
                                    <input className="form-input" type="file" accept=".ovpn" onChange={e => setConfigUpload({ ...configUpload, file: e.target.files[0] })} required />
                                </div>
                                <button type="submit" className="btn btn-primary btn-block" disabled={uploading}>
                                    {uploading ? <Loader2 className="spin" /> : 'Save & Upload'}
                                </button>
                            </form>
                        </div>
                    </div>

                    {/* Policy Routing */}
                    <div className="clients-section glass-panel">
                        <div className="card-header">
                            <div>
                                <h3>Split Tunnel Policies</h3>
                                <p className="subtitle">Only these IPs connect via VPN</p>
                            </div>
                        </div>

                        <div className="policy-add-row">
                            <input
                                className="form-input"
                                type="text"
                                placeholder="Device IP (e.g. 192.168.1.55)"
                                value={newPolicyIP}
                                onChange={e => setNewPolicyIP(e.target.value)}
                            />
                            <button type="button" className="btn btn-primary" onClick={handleAddPolicy}>Add Rule</button>
                        </div>

                        <div className="policy-list">
                            {policies.length === 0 && <p className="text-muted">No rules active. Traffic uses default ISP gateway.</p>}
                            {policies.map((p, idx) => (
                                <div key={idx} className="client-item policy-item">
                                    <div className="client-info">
                                        <Network size={20} className="icon-blue" />
                                        <div className="client-details">
                                            <strong>{p.source_ip}</strong>
                                            <span>Routed via VPN</span>
                                        </div>
                                    </div>
                                    <button type="button" className="btn-icon bordered danger" onClick={() => handleDeletePolicy(p.source_ip)}>
                                        <Trash2 size={16} />
                                    </button>
                                </div>
                            ))}
                        </div>
                    </div>
                </div>
            ) : (
                <DDNSTab
                    ddnsConfig={ddnsConfig}
                    setDdnsConfig={setDdnsConfig}
                    savingDdns={savingDdns}
                    verifyingDdns={verifyingDdns}
                    syncingDdns={syncingDdns}
                    handleSaveDDNS={handleSaveDDNS}
                    handleVerifyDDNS={handleVerifyDDNS}
                    handleSyncDDNS={handleSyncDDNS}
                />
            )}

            <RemoteAccessModals
                showModal={showModal}
                setShowModal={setShowModal}
                newClientName={newClientName}
                setNewClientName={setNewClientName}
                generating={generating}
                handleAddClient={handleAddClient}
                showQR={showQR}
                setShowQR={setShowQR}
                copyToClipboard={copyToClipboard}
                handleDownload={handleDownload}
                showOvpnModal={showOvpnModal}
                setShowOvpnModal={setShowOvpnModal}
                newOvpnClientName={newOvpnClientName}
                setNewOvpnClientName={setNewOvpnClientName}
                handleAddOvpnClient={handleAddOvpnClient}
            />
        </div>
    );
};

export default RemoteAccess;
