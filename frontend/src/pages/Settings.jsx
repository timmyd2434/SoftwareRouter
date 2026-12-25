import React, { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';
import { Settings as SettingsIcon, Shield, Cloud, Terminal, Save, Lock, User, CheckCircle, AlertCircle, Loader2, Globe, RotateCcw, Trash2, Download, GitBranch, RefreshCw } from 'lucide-react';
import { API_ENDPOINTS, authFetch } from '../apiConfig';
import ConfirmModal from '../components/ConfirmModal';
import './Settings.css';

const Settings = () => {
    const [config, setConfig] = useState({
        cf_token: '',
        protected_subnet: '10.0.0.0/24',
        ad_blocker: 'none',
        openvpn_port: 1194,
        web_access: {
            allow_wan: false,
            wan_port_http: 980,
            wan_port_https: 9443
        }
    });

    const [adguardSettings, setAdguardSettings] = useState({
        url: '',
        username: '',
        password: ''
    });

    const [unifiUrl, setUnifiUrl] = useState('');

    const [creds, setCreds] = useState({
        currentPassword: '',
        newUsername: '',
        newPassword: '',
        confirmPassword: ''
    });

    const [loading, setLoading] = useState(true);
    const [saving, setSaving] = useState(null); // 'config' or 'creds'
    const [message, setMessage] = useState({ type: '', text: '' });

    useEffect(() => {
        fetchConfig();
        fetchAdGuardSettings();
    }, []);

    const fetchConfig = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.CONFIG);
            if (res.ok) {
                const data = await res.json();
                setConfig({
                    ...data,
                    web_access: data.web_access || { allow_wan: false, wan_port_http: 980, wan_port_https: 9443 },
                    dns_privacy: data.dns_privacy || { enabled: false, provider: 'cloudflare', mode: 'opportunistic' },
                    adguard: data.adguard || { url: '', username: '', password: '' }
                });
            }
        } catch (err) {
            console.error('Failed to fetch config', err);
        } finally {
            setLoading(false);
        }
    };

    const fetchAdGuardSettings = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.SETTINGS);
            if (res.ok) {
                const data = await res.json();
                if (data.adguard) {
                    setAdguardSettings({
                        url: data.adguard.url || '',
                        username: data.adguard.username || '',
                        password: data.adguard.password || ''
                    });
                }
                const loadedUnifiUrl = data.unifi_url || '';
                setUnifiUrl(loadedUnifiUrl);
                try {
                    localStorage.setItem('sr_unifi_url', loadedUnifiUrl);
                } catch {
                    // Ignore storage errors
                }
                window.dispatchEvent(new CustomEvent('sr-settings-updated', { detail: { unifi_url: loadedUnifiUrl } }));
            }
        } catch (err) {
            console.error('Failed to fetch AdGuard settings', err);
        }
    };

    const handleSaveAdGuard = async (e) => {
        e.preventDefault();
        setSaving('adguard');
        setMessage({ type: '', text: '' });

        try {
            const res = await authFetch(API_ENDPOINTS.SETTINGS, {
                method: 'POST',
                body: JSON.stringify({ adguard: adguardSettings })
            });
            if (res.ok) {
                setMessage({ type: 'success', text: 'AdGuard settings saved successfully' });
                await fetchAdGuardSettings(); // Refresh to get masked password
            } else {
                setMessage({ type: 'error', text: 'Failed to save AdGuard settings' });
            }
        } catch {
            setMessage({ type: 'error', text: 'Network error' });
        } finally {
            setSaving(null);
        }
    };

    const handleSaveUnifiUrl = async (e) => {
        e.preventDefault();
        setSaving('unifi');
        setMessage({ type: '', text: '' });

        const trimmed = unifiUrl.trim();
        try {
            const res = await authFetch(API_ENDPOINTS.SETTINGS, {
                method: 'POST',
                body: JSON.stringify({ unifi_url: trimmed })
            });
            if (res.ok) {
                setUnifiUrl(trimmed);
                try {
                    localStorage.setItem('sr_unifi_url', trimmed);
                } catch {
                    // Ignore storage errors
                }
                window.dispatchEvent(new CustomEvent('sr-settings-updated', { detail: { unifi_url: trimmed } }));
                setMessage({ type: 'success', text: 'UniFi Controller URL saved successfully' });
            } else {
                const errText = await res.text();
                setMessage({ type: 'error', text: errText || 'Failed to save UniFi Controller URL' });
            }
        } catch {
            setMessage({ type: 'error', text: 'Network error' });
        } finally {
            setSaving(null);
        }
    };

    const handleSaveConfig = async (e) => {
        e.preventDefault();
        setSaving('config');
        setMessage({ type: '', text: '' });

        try {
            const res = await authFetch(API_ENDPOINTS.CONFIG, {
                method: 'POST',
                body: JSON.stringify(config)
            });
            if (res.ok) {
                setMessage({ type: 'success', text: 'Configuration saved successfully' });
            } else {
                setMessage({ type: 'error', text: 'Failed to save configuration' });
            }
        } catch {
            setMessage({ type: 'error', text: 'Network error' });
        } finally {
            setSaving(null);
        }
    };

    const handleUpdateCreds = async (e) => {
        e.preventDefault();
        if (creds.newPassword !== creds.confirmPassword) {
            setMessage({ type: 'error', text: 'Passwords do not match' });
            return;
        }

        setSaving('creds');
        setMessage({ type: '', text: '' });

        try {
            const res = await authFetch(API_ENDPOINTS.UPDATE_CREDS, {
                method: 'POST',
                body: JSON.stringify({
                    currentPassword: creds.currentPassword,
                    newUsername: creds.newUsername,
                    newPassword: creds.newPassword
                })
            });
            if (res.ok) {
                // The server revokes every session on a credential change: sign in again.
                setMessage({ type: 'success', text: 'Credentials updated. Please sign in again.' });
                localStorage.removeItem('sr_user');
                setCreds({ currentPassword: '', newUsername: '', newPassword: '', confirmPassword: '' });
                setTimeout(() => window.location.reload(), 1500);
            } else {
                setMessage({ type: 'error', text: res.status === 401 ? 'Current password is incorrect' : 'Failed to update credentials' });
            }
        } catch {
            setMessage({ type: 'error', text: 'Network error' });
        } finally {
            setSaving(null);
        }
    };

    if (loading) {
        return <div className="settings-loading"><Loader2 className="spin" /> Loading configurations...</div>;
    }

    return (
        <div className="settings-container">
            <div className="section-header">
                <div>
                    <h2>Advanced System Settings</h2>
                    <span className="subtitle">Configure security, networking, and authentication</span>
                </div>
                {message.text && (
                    <div className={`alert ${message.type === 'success' ? 'alert-success' : 'alert-danger'}`}>
                        {message.type === 'success' ? <CheckCircle size={18} /> : <AlertCircle size={18} />}
                        {message.text}
                    </div>
                )}
            </div>

            <div className="settings-grid">
                {/* Auth Settings */}
                <div className="settings-card glass-panel">
                    <div className="card-header">
                        <Lock size={20} className="header-icon" />
                        <h3>Administrative Access</h3>
                    </div>
                    <form onSubmit={handleUpdateCreds} className="card-form">
                        <div className="input-group">
                            <label>Current Password</label>
                            <div className="field-wrapper">
                                <Lock size={18} />
                                <input
                                    type="password"
                                    value={creds.currentPassword}
                                    onChange={e => setCreds({ ...creds, currentPassword: e.target.value })}
                                    placeholder="Enter current password"
                                    autoComplete="current-password"
                                    required
                                />
                            </div>
                        </div>
                        <div className="input-group">
                            <label>New Username</label>
                            <div className="field-wrapper">
                                <User size={18} />
                                <input
                                    type="text"
                                    value={creds.newUsername}
                                    onChange={e => setCreds({ ...creds, newUsername: e.target.value })}
                                    placeholder="Enter new username"
                                    required
                                />
                            </div>
                        </div>
                        <div className="input-group">
                            <label>New Password</label>
                            <div className="field-wrapper">
                                <Lock size={18} />
                                <input
                                    type="password"
                                    value={creds.newPassword}
                                    onChange={e => setCreds({ ...creds, newPassword: e.target.value })}
                                    placeholder="••••••••"
                                    required
                                />
                            </div>
                        </div>
                        <div className="input-group">
                            <label>Confirm Password</label>
                            <div className="field-wrapper">
                                <Lock size={18} />
                                <input
                                    type="password"
                                    value={creds.confirmPassword}
                                    onChange={e => setCreds({ ...creds, confirmPassword: e.target.value })}
                                    placeholder="••••••••"
                                    required
                                />
                            </div>
                        </div>
                        <button type="submit" className="btn btn-primary btn-block" disabled={saving}>
                            {saving === 'creds' ? <Loader2 size={18} className="spin" /> : <Save size={18} />}
                            Update Access
                        </button>
                    </form>
                </div>

                {/* AdGuard Home Integration */}
                <div className="settings-card glass-panel">
                    <div className="card-header">
                        <Shield size={20} className="header-icon shield" />
                        <h3>AdGuard Home Integration</h3>
                    </div>
                    <form onSubmit={handleSaveAdGuard} className="card-form">
                        <div className="input-group">
                            <label>AdGuard Home URL</label>
                            <div className="field-wrapper">
                                <Globe size={18} />
                                <input
                                    type="text"
                                    value={adguardSettings.url}
                                    onChange={e => setAdguardSettings({ ...adguardSettings, url: e.target.value })}
                                    placeholder="http://localhost:3000"
                                    required
                                />
                            </div>
                            <span className="form-hint">Full URL including protocol (http:// or https://)</span>
                        </div>
                        <div className="input-group">
                            <label>Username</label>
                            <div className="field-wrapper">
                                <User size={18} />
                                <input
                                    type="text"
                                    value={adguardSettings.username}
                                    onChange={e => setAdguardSettings({ ...adguardSettings, username: e.target.value })}
                                    placeholder="admin"
                                />
                            </div>
                        </div>
                        <div className="input-group">
                            <label>Password</label>
                            <div className="field-wrapper">
                                <Lock size={18} />
                                <input
                                    type="password"
                                    value={adguardSettings.password}
                                    onChange={e => setAdguardSettings({ ...adguardSettings, password: e.target.value })}
                                    placeholder="Enter password"
                                />
                            </div>
                            <span className="form-hint">Leave as **** to keep existing password</span>
                        </div>
                        <button type="submit" className="btn btn-primary btn-block" disabled={saving}>
                            {saving === 'adguard' ? <Loader2 size={18} className="spin" /> : <Save size={18} />}
                            Save AdGuard Settings
                        </button>
                    </form>
                </div>

                {/* UniFi Controller Link */}
                <div className="settings-card glass-panel">
                    <div className="card-header">
                        <Globe size={20} className="header-icon vpn" />
                        <h3>UniFi Controller Link</h3>
                    </div>
                    <form onSubmit={handleSaveUnifiUrl} className="card-form">
                        <div className="input-group">
                            <label>UniFi Controller URL</label>
                            <div className="field-wrapper">
                                <Globe size={18} />
                                <input
                                    type="text"
                                    value={unifiUrl}
                                    onChange={e => setUnifiUrl(e.target.value)}
                                    placeholder={`https://${window.location.hostname}:8443`}
                                />
                            </div>
                            <span className="form-hint">
                                Custom URL (e.g. https://192.168.1.10:8443) used for the sidebar shortcut when behind a proxy. Leave blank for default.
                            </span>
                        </div>
                        <button type="submit" className="btn btn-primary btn-block" disabled={saving}>
                            {saving === 'unifi' ? <Loader2 size={18} className="spin" /> : <Save size={18} />}
                            Save UniFi URL
                        </button>
                    </form>
                </div>

                {/* Access Control */}
                <div className="settings-card glass-panel">
                    <div className="card-header">
                        <Lock size={20} className="header-icon shield" />
                        <h3>Access Control</h3>
                    </div>
                    <form onSubmit={handleSaveConfig} className="card-form">
                        <div className="form-group checkbox-group">
                            <label className="checkbox-label">
                                <input
                                    type="checkbox"
                                    checked={config.web_access?.allow_wan || false}
                                    onChange={e => setConfig({
                                        ...config,
                                        web_access: { ...config.web_access, allow_wan: e.target.checked }
                                    })}
                                />
                                Allow WAN Access to WebUI
                            </label>
                            <p className="form-hint">
                                If enabled, the WebUI will be accessible from the WAN IP on the specified ports.
                                <strong> Use with caution.</strong>
                            </p>
                        </div>

                        {config.web_access?.allow_wan && (
                            <div className="form-row">
                                <div className="input-group">
                                    <label>WAN HTTP Port</label>
                                    <div className="field-wrapper">
                                        <Globe size={18} />
                                        <input
                                            type="number"
                                            value={config.web_access?.wan_port_http || 980}
                                            onChange={e => setConfig({
                                                ...config,
                                                web_access: { ...config.web_access, wan_port_http: parseInt(e.target.value) }
                                            })}
                                            placeholder="980"
                                        />
                                    </div>
                                </div>
                                <div className="input-group">
                                    <label>WAN HTTPS Port</label>
                                    <div className="field-wrapper">
                                        <Lock size={18} />
                                        <input
                                            type="number"
                                            value={config.web_access?.wan_port_https || 9443}
                                            onChange={e => setConfig({
                                                ...config,
                                                web_access: { ...config.web_access, wan_port_https: parseInt(e.target.value) }
                                            })}
                                            placeholder="9443"
                                        />
                                    </div>
                                </div>
                            </div>
                        )}
                        <button type="submit" className="btn btn-primary btn-block" disabled={saving}>
                            {saving === 'config' ? <Loader2 size={18} className="spin" /> : <Save size={18} />}
                            Save Access Settings
                        </button>
                    </form>
                </div>

                {/* Appearance / Skin */}
                <div className="settings-card glass-panel">
                    <div className="card-header">
                        <Globe size={20} className="header-icon" />
                        <h3>Appearance &amp; Skin</h3>
                    </div>
                    <div className="card-form">
                        <div className="input-group">
                            <label>Dashboard Theme</label>
                            <select
                                className="form-select"
                                defaultValue={localStorage.getItem('sr_theme') || 'slate'}
                                onChange={(e) => {
                                    const theme = e.target.value;
                                    localStorage.setItem('sr_theme', theme);
                                    if (theme === 'slate') {
                                        document.documentElement.removeAttribute('data-theme');
                                    } else {
                                        document.documentElement.setAttribute('data-theme', theme);
                                    }
                                }}
                            >
                                <option value="slate">Midnight Slate (Default)</option>
                                <option value="starry-night">Starry Night</option>
                                <option value="forest">Forest</option>
                                <option value="amber-dark">Charcoal Amber</option>
                                <option value="velvet-rose">Velvet Rose</option>
                                <option value="emerald">Cyber Emerald</option>
                                <option value="nord">Nordic Frost</option>
                                <option value="light">Clean Daylight</option>
                            </select>
                        </div>
                    </div>
                </div>

                {/* Cloudflare Tunnel */}
                <div className="settings-card glass-panel">
                    <div className="card-header">
                        <Cloud size={20} className="header-icon cloud" />
                        <h3>Cloudflare Tunnel (Argo)</h3>
                    </div>
                    <form onSubmit={handleSaveConfig} className="card-form">
                        <div className="input-group">
                            <label>Tunnel Token</label>
                            <div className="field-wrapper">
                                <Terminal size={18} />
                                <input
                                    type="password"
                                    value={config.cf_token}
                                    onChange={e => setConfig({ ...config, cf_token: e.target.value })}
                                    placeholder="Paste eye-ball token"
                                />
                            </div>
                            <span className="form-hint">The token provided in your Cloudflare Zero Trust dashboard.</span>
                        </div>
                        <div className="input-group">
                            <label>Protected Subnet Path</label>
                            <div className="field-wrapper">
                                <Globe size={18} />
                                <input
                                    type="text"
                                    value={config.protected_subnet}
                                    onChange={e => setConfig({ ...config, protected_subnet: e.target.value })}
                                    placeholder="192.168.10.0/24"
                                />
                            </div>
                            <span className="form-hint">This subnet will be routed exclusively through the tunnel.</span>
                        </div>
                        <button type="submit" className="btn btn-primary btn-block" disabled={saving}>
                            {saving === 'config' ? <Loader2 size={18} className="spin" /> : <Save size={18} />}
                            Deploy Tunnel Config
                        </button>
                    </form>
                </div>

                <div className="settings-card glass-panel dns-privacy-card">
                    <div className="card-header">
                        <Shield size={20} className="header-icon shield" />
                        <h3>DNS Privacy (DoT/DoH)</h3>
                    </div>
                    <form onSubmit={handleSaveConfig} className="card-form">
                        <div className="form-group checkbox-group">
                            <label className="checkbox-label">
                                <input
                                    type="checkbox"
                                    checked={config.dns_privacy?.enabled || false}
                                    onChange={e => setConfig({
                                        ...config,
                                        dns_privacy: { ...config.dns_privacy, enabled: e.target.checked }
                                    })}
                                />
                                Enable DNS Encryption (System-wide)
                            </label>
                            <p className="form-hint">
                                Encrypts upstream DNS using DNS-over-TLS (DoT) via Unbound &amp; systemd-resolved.
                                When AdGuard Home or Pi-hole is enabled, Unbound automatically runs on <code>127.0.0.1:5335</code> — set your ad-blocker&apos;s upstream DNS to <code>127.0.0.1:5335</code>.
                            </p>
                        </div>
                        
                        {config.dns_privacy?.enabled && (
                            <>
                                <div className="input-group">
                                    <label>DNS Provider</label>
                                    <select
                                        className="form-select"
                                        value={config.dns_privacy?.provider || 'cloudflare'}
                                        onChange={e => setConfig({
                                            ...config,
                                            dns_privacy: { ...config.dns_privacy, provider: e.target.value }
                                        })}
                                    >
                                        <option value="cloudflare">Cloudflare (1.1.1.1)</option>
                                        <option value="quad9">Quad9 (9.9.9.9)</option>
                                        <option value="google">Google (8.8.8.8)</option>
                                    </select>
                                </div>
                                <div className="input-group">
                                    <label>Strict Mode</label>
                                    <select
                                        className="form-select"
                                        value={config.dns_privacy?.mode || 'opportunistic'}
                                        onChange={e => setConfig({
                                            ...config,
                                            dns_privacy: { ...config.dns_privacy, mode: e.target.value }
                                        })}
                                    >
                                        <option value="opportunistic">Opportunistic (Fallback to unencrypted)</option>
                                        <option value="strict">Strict (Fail if encryption fails)</option>
                                    </select>
                                </div>
                            </>
                        )}
                        
                        <button type="submit" className="btn btn-primary btn-block" disabled={saving}>
                            {saving === 'config' ? <Loader2 size={18} className="spin" /> : <Save size={18} />}
                            Save DNS Privacy Config
                        </button>
                    </form>
                </div>

                {/* DNS Adblocker */}
                <div className="settings-card glass-panel">
                    <div className="card-header">
                        <Shield size={20} className="header-icon shield" />
                        <h3>DNS Ad-Blocker Select</h3>
                    </div>
                    <div className="dns-selection">
                        <label className={`dns-option ${config.ad_blocker === 'none' ? 'active' : ''}`}>
                            <input
                                type="radio"
                                name="adblocker"
                                value="none"
                                checked={config.ad_blocker === 'none'}
                                onChange={e => setConfig({ ...config, ad_blocker: e.target.value })}
                            />
                            <div className="option-content">
                                <strong>Default (Unbound)</strong>
                                <span>No ad-blocking, internal recursive DNS only.</span>
                            </div>
                        </label>
                        <label className={`dns-option ${config.ad_blocker === 'adguard' ? 'active' : ''}`}>
                            <input
                                type="radio"
                                name="adblocker"
                                value="adguard"
                                checked={config.ad_blocker === 'adguard'}
                                onChange={e => setConfig({ ...config, ad_blocker: e.target.value })}
                            />
                            <div className="option-content">
                                <strong>AdGuard Home</strong>
                                <span>Premium UI, extremely fast, excellent filtering.</span>
                            </div>
                        </label>
                        <label className={`dns-option ${config.ad_blocker === 'pihole' ? 'active' : ''}`}>
                            <input
                                type="radio"
                                name="adblocker"
                                value="pihole"
                                checked={config.ad_blocker === 'pihole'}
                                onChange={e => setConfig({ ...config, ad_blocker: e.target.value })}
                            />
                            <div className="option-content">
                                <strong>Pi-hole (FTL)</strong>
                                <span>The classic standard for network-wide ad blocking.</span>
                            </div>
                        </label>
                        <button type="button" onClick={handleSaveConfig} className="btn btn-primary btn-block" disabled={saving}>
                            {saving === 'config' ? <Loader2 size={18} className="spin" /> : <Save size={18} />}
                            Apply DNS Choice
                        </button>
                    </div>
                </div>

                {/* VPN Settings Preview */}
                <div className="settings-card glass-panel">
                    <div className="card-header">
                        <Globe size={20} className="header-icon vpn" />
                        <h3>VPN Gateway Options</h3>
                    </div>
                    <div className="card-info">
                        <div className="info-stat">
                            <span>Primary VPN Port</span>
                            <strong>{config.openvpn_port}</strong>
                        </div>
                        <p className="note">
                            OpenVPN configuration generation is coming in the next module.
                            WireGuard remains the recommended high-performance choice.
                        </p>
                    </div>
                </div>

                {/* Backup & Restore */}
                <div className="settings-card glass-panel">
                    <div className="card-header">
                        <Save size={20} className="header-icon" />
                        <h3>Backup & Restore</h3>
                    </div>
                    <BackupRestore />
                </div>

                {/* System Update */}
                <div className="settings-card glass-panel">
                    <div className="card-header">
                        <Download size={20} className="header-icon" />
                        <h3>Software Update</h3>
                    </div>
                    <SystemUpdate />
                </div>

                {/* Session Management */}
                <div className="settings-card glass-panel">
                    <div className="card-header">
                        <Shield size={20} className="header-icon" />
                        <h3>Active Sessions</h3>
                    </div>
                    <SessionManagement />
                </div>
            </div>
        </div>
    );
};

const BackupRestore = () => {
    const [backups, setBackups] = useState([]);
    const [loading, setLoading] = useState(false);
    const [message, setMessage] = useState({ type: '', text: '' });
    
    // Modal & Password states
    const [showCreateModal, setShowCreateModal] = useState(false);
    const [createPassword, setCreatePassword] = useState('');
    
    const [showRestoreModal, setShowRestoreModal] = useState(false);
    const [restorePassword, setRestorePassword] = useState('');
    const [selectedFile, setSelectedFile] = useState(null);
    const [selectedLocalBackup, setSelectedLocalBackup] = useState(null);

    const fetchBackups = async () => {
        try {
            const res = await authFetch('/api/backup/list');
            if (res.ok) {
                const data = await res.json();
                setBackups(data || []);
            }
        } catch (err) {
            console.error('Failed to fetch backups', err);
        }
    };

    useEffect(() => {
        fetchBackups();
    }, []);

    const handleCreateBackup = async (e) => {
        if (e) e.preventDefault();
        if (!createPassword) {
            setMessage({ type: 'error', text: 'Encryption password is required to create a backup' });
            return;
        }

        try {
            setLoading(true);
            setMessage({ type: '', text: '' });

            const res = await authFetch('/api/backup/create', {
                method: 'POST',
                body: JSON.stringify({ password: createPassword })
            });
            if (res.ok) {
                const blob = await res.blob();
                const url = window.URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `softrouter-backup-${new Date().toISOString().split('T')[0]}.enc`;
                document.body.appendChild(a);
                a.click();
                window.URL.revokeObjectURL(url);
                document.body.removeChild(a);

                setMessage({ type: 'success', text: 'Encrypted backup created and downloaded!' });
                setShowCreateModal(false);
                setCreatePassword('');
                fetchBackups();
            } else {
                const text = await res.text();
                setMessage({ type: 'error', text: text || 'Failed to create backup' });
            }
        } catch {
            setMessage({ type: 'error', text: 'Network error creating backup' });
        } finally {
            setLoading(false);
        }
    };

    const handleRestoreBackup = async (e) => {
        if (e) e.preventDefault();
        if (!selectedFile && !selectedLocalBackup) return;
        if (!restorePassword) {
            setMessage({ type: 'error', text: 'Decryption password is required to restore backup' });
            return;
        }

        try {
            setLoading(true);
            setMessage({ type: '', text: '' });

            let res;
            if (selectedLocalBackup) {
                res = await authFetch('/api/backup/restore-local', {
                    method: 'POST',
                    body: JSON.stringify({
                        filename: selectedLocalBackup.filename,
                        password: restorePassword
                    })
                });
            } else {
                const formData = new FormData();
                formData.append('file', selectedFile);
                formData.append('password', restorePassword);

                res = await authFetch('/api/backup/restore', {
                    method: 'POST',
                    body: formData,
                    headers: {} // Browser sets multipart boundary automatically
                });
            }

            if (res.ok) {
                setMessage({ type: 'success', text: 'Backup restored successfully! System config reloaded.' });
                setShowRestoreModal(false);
                setSelectedFile(null);
                setSelectedLocalBackup(null);
                setRestorePassword('');
            } else {
                const text = await res.text();
                setMessage({ type: 'error', text: text || 'Failed to restore backup' });
            }
        } catch {
            setMessage({ type: 'error', text: 'Network error restoring backup' });
        } finally {
            setLoading(false);
        }
    };

    const handleDeleteBackup = async (filename) => {
        if (!confirm(`Delete backup "${filename}"? This cannot be undone.`)) return;
        try {
            setMessage({ type: '', text: '' });
            const res = await authFetch(`${API_ENDPOINTS.BACKUP_DELETE}?filename=${encodeURIComponent(filename)}`, {
                method: 'DELETE'
            });
            if (res.ok) {
                setMessage({ type: 'success', text: 'Backup deleted successfully' });
                fetchBackups();
            } else {
                setMessage({ type: 'error', text: 'Failed to delete backup' });
            }
        } catch {
            setMessage({ type: 'error', text: 'Network error' });
        }
    };

    return (
        <div className="backup-section">
            {message.text && (
                <div className={`alert ${message.type === 'success' ? 'alert-success' : message.type === 'error' ? 'alert-danger' : 'alert-info'}`}>
                    {message.type === 'success' ? <CheckCircle size={16} /> : <AlertCircle size={16} />}
                    {message.text}
                </div>
            )}

            <div className="backup-actions">
                <button type="button" onClick={() => { setCreatePassword(''); setShowCreateModal(true); }} className="btn btn-primary" disabled={loading}>
                    {loading ? <Loader2 size={18} className="spin" /> : <Save size={18} />}
                    Create Backup
                </button>

                <label className="btn btn-secondary file-upload-btn">
                    <input
                        type="file"
                        accept=".enc,.json"
                        onChange={(e) => {
                            if (e.target.files[0]) {
                                setSelectedFile(e.target.files[0]);
                                setSelectedLocalBackup(null);
                                setRestorePassword('');
                                setShowRestoreModal(true);
                            }
                        }}
                        style={{ display: 'none' }}
                    />
                    <Cloud size={18} />
                    Upload & Restore
                </label>
            </div>

            {backups.length > 0 && (
                <div className="backup-list table-container">
                    <h4>Available Backups</h4>
                    <table className="data-table">
                        <thead>
                            <tr>
                                <th>Filename</th>
                                <th>Date</th>
                                <th>Size</th>
                                <th className="actions-cell">Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            {backups.map((backup, idx) => (
                                <tr key={idx}>
                                    <td>{backup.filename}</td>
                                    <td>{new Date(backup.timestamp).toLocaleString()}</td>
                                    <td>{(backup.size / 1024).toFixed(1)} KB</td>
                                    <td className="actions-cell">
                                        <button
                                            type="button"
                                            className="btn-icon primary"
                                            onClick={() => {
                                                setSelectedLocalBackup(backup);
                                                setSelectedFile(null);
                                                setRestorePassword('');
                                                setShowRestoreModal(true);
                                            }}
                                            title="Restore this backup"
                                        >
                                            <RotateCcw size={14} />
                                        </button>
                                        <button
                                            type="button"
                                            className="btn-icon danger"
                                            onClick={() => handleDeleteBackup(backup.filename)}
                                            title="Delete this backup"
                                        >
                                            <Trash2 size={14} />
                                        </button>
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}

            {/* Create Backup Modal */}
            {showCreateModal && createPortal(
                <div className="modal-overlay">
                    <div className="modal-content modal-sm">
                        <div className="modal-header">
                            <h3>Create Encrypted Backup</h3>
                            <button type="button" className="modal-close" onClick={() => setShowCreateModal(false)} aria-label="Close">✕</button>
                        </div>
                        <form className="modal-form" onSubmit={handleCreateBackup}>
                            <div className="modal-body">
                                <p>
                                    Enter a password to encrypt this system backup (AES-256-GCM). You will need this password to restore the backup.
                                </p>
                                <div className="form-group">
                                    <label>Encryption Password</label>
                                    <input
                                        type="password"
                                        className="form-input"
                                        placeholder="Enter password"
                                        autoComplete="new-password"
                                        value={createPassword}
                                        onChange={(e) => setCreatePassword(e.target.value)}
                                        required
                                        autoFocus
                                    />
                                </div>
                            </div>
                            <div className="modal-footer">
                                <button type="button" className="btn btn-secondary" onClick={() => setShowCreateModal(false)}>Cancel</button>
                                <button type="submit" className="btn btn-primary" disabled={loading || !createPassword}>
                                    {loading ? <Loader2 size={16} className="spin" /> : <Save size={16} />}
                                    Encrypt & Download
                                </button>
                            </div>
                        </form>
                    </div>
                </div>,
                document.body
            )}

            {/* Restore Backup Modal */}
            {showRestoreModal && createPortal(
                <div className="modal-overlay">
                    <div className="modal-content modal-sm">
                        <div className="modal-header">
                            <h3>Restore Backup</h3>
                            <button type="button" className="modal-close" onClick={() => {
                                setShowRestoreModal(false);
                                setSelectedFile(null);
                                setSelectedLocalBackup(null);
                            }} aria-label="Close">✕</button>
                        </div>
                        <form className="modal-form" onSubmit={handleRestoreBackup}>
                            <div className="modal-body">
                                <p>
                                    Restoring from: <strong>{selectedLocalBackup ? selectedLocalBackup.filename : selectedFile?.name}</strong>
                                </p>
                                <div className="form-group">
                                    <label>Decryption Password</label>
                                    <input
                                        type="password"
                                        className="form-input"
                                        placeholder="Enter backup password"
                                        autoComplete="new-password"
                                        value={restorePassword}
                                        onChange={(e) => setRestorePassword(e.target.value)}
                                        required
                                        autoFocus
                                    />
                                </div>
                            </div>
                            <div className="modal-footer">
                                <button type="button" className="btn btn-secondary" onClick={() => {
                                    setShowRestoreModal(false);
                                    setSelectedFile(null);
                                    setSelectedLocalBackup(null);
                                }}>Cancel</button>
                                <button type="submit" className="btn btn-warning" disabled={loading || !restorePassword}>
                                    {loading ? <Loader2 size={16} className="spin" /> : <RotateCcw size={16} />}
                                    Confirm Restore
                                </button>
                            </div>
                        </form>
                    </div>
                </div>,
                document.body
            )}
        </div>
    );
};

// Session Management Component
const SessionManagement = () => {
    const [sessions, setSessions] = useState([]);
    const [loading, setLoading] = useState(true);
    const [showRevokeModal, setShowRevokeModal] = useState(false);
    const [sessionToRevoke, setSessionToRevoke] = useState(null);
    const [message, setMessage] = useState({ type: '', text: '' });

    const fetchSessions = async () => {
        try {
            setLoading(true);
            const res = await authFetch('/api/sessions');
            if (res.ok) {
                const data = await res.json();
                setSessions(data || []);
            }
        } catch (err) {
            console.error('Failed to fetch sessions', err);
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        fetchSessions();
    }, []);

    const handleRevokeSession = async () => {
        if (!sessionToRevoke) return;

        try {
            const sessionId = sessionToRevoke.id;
            if (!sessionId) {
                setMessage({ type: 'error', text: 'Invalid session ID' });
                return;
            }

            const res = await authFetch(`/api/sessions?id=${encodeURIComponent(sessionId)}`, {
                method: 'DELETE'
            });

            if (res.ok) {
                setMessage({ type: 'success', text: 'Session revoked successfully' });
                fetchSessions();
            } else {
                setMessage({ type: 'error', text: 'Failed to revoke session' });
            }
        } catch {
            setMessage({ type: 'error', text: 'Network error revoking session' });
        } finally {
            setShowRevokeModal(false);
            setSessionToRevoke(null);
        }
    };

    if (loading) {
        return <div className="loading-sm"><Loader2 className="spin" /> Loading sessions...</div>;
    }

    return (
        <div className="session-section">
            {message.text && (
                <div className={`alert ${message.type === 'success' ? 'alert-success' : message.type === 'error' ? 'alert-danger' : 'alert-info'}`}>
                    {message.type === 'success' ? <CheckCircle size={16} /> : <AlertCircle size={16} />}
                    {message.text}
                </div>
            )}

            {sessions.length === 0 ? (
                <div className="empty-state-sm">No active sessions</div>
            ) : (
                <div className="table-container">
                <table className="data-table">
                    <thead>
                        <tr>
                            <th>IP Address</th>
                            <th>Last Used</th>
                            <th>Expires</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        {sessions.map((session, idx) => (
                            <tr key={idx} className={session.is_current ? 'current-session' : ''}>
                                <td>
                                    {session.ip_address}
                                    {session.is_current && <span className="badge badge-info" style={{ marginLeft: '0.5rem' }}>Current</span>}
                                </td>
                                <td>{new Date(session.last_used).toLocaleString()}</td>
                                <td>{new Date(session.expires_at).toLocaleString()}</td>
                                <td>
                                    {!session.is_current && (
                                        <button
                                            type="button"
                                            onClick={() => {
                                                setSessionToRevoke(session);
                                                setShowRevokeModal(true);
                                            }}
                                            className="btn btn-sm btn-outline-danger"
                                        >
                                            Revoke
                                        </button>
                                    )}
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
                </div>
            )}

            <ConfirmModal
                isOpen={showRevokeModal}
                title="Revoke Session"
                message="Are you sure you want to revoke this session? The user will be logged out."
                onConfirm={handleRevokeSession}
                onCancel={() => {
                    setShowRevokeModal(false);
                    setSessionToRevoke(null);
                }}
                confirmText="Revoke"
                danger={true}
            />
        </div>
    );
};

// System Update Component
const SystemUpdate = () => {
    const [selectedBranch, setSelectedBranch] = useState('Dev');
    const [status, setStatus] = useState(null);
    const [checking, setChecking] = useState(false);
    const [updating, setUpdating] = useState(false);
    const [showUpdateModal, setShowUpdateModal] = useState(false);
    const [message, setMessage] = useState({ type: '', text: '' });

    const fetchStatus = async (branch = selectedBranch) => {
        try {
            setChecking(true);
            setMessage({ type: '', text: '' });
            const res = await authFetch(`${API_ENDPOINTS.UPDATE_STATUS}?branch=${branch}`);
            if (res.ok) {
                const data = await res.json();
                setStatus(data);
            } else {
                setMessage({ type: 'error', text: 'Failed to fetch update status' });
            }
        } catch (err) {
            console.error('Error fetching update status:', err);
            setMessage({ type: 'error', text: 'Network error checking update status' });
        } finally {
            setChecking(false);
        }
    };

    useEffect(() => {
        fetchStatus(selectedBranch);
    }, [selectedBranch]);

    const handleApplyUpdate = async () => {
        try {
            setUpdating(true);
            setShowUpdateModal(false);
            setMessage({ type: 'info', text: 'Initiating system update... The service will rebuild and restart.' });

            // Always force rebuild so update.sh compiles the new binary even when
            // git already has the latest commits pulled (e.g. the fetch happened
            // earlier but the binary was never rebuilt).
            const force = true;
            const res = await authFetch(API_ENDPOINTS.UPDATE_APPLY, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ branch: selectedBranch, force: force })
            });

            if (res.ok) {
                setMessage({ type: 'info', text: 'Update in progress... Waiting for service to complete build and restart.' });

                // Snapshot the commit hash BEFORE the update starts so we can
                // detect when the service has restarted with the new binary.
                const commitBefore = status ? status.current_commit : null;

                // Poll every 4s for up to 120s (30 attempts).
                // The service stops and rebuilds during the update, so the first
                // few polls may fail (connection refused) — that's expected.
                let attempts = 0;
                const interval = setInterval(async () => {
                    attempts++;
                    try {
                        const statusRes = await authFetch(`${API_ENDPOINTS.UPDATE_STATUS}?branch=${selectedBranch}`);
                        if (statusRes.ok) {
                            const data = await statusRes.json();
                            // Only declare success once the running commit has changed,
                            // or after 3 successful polls post-restart (handles force rebuild
                            // where the commit hash stays the same).
                            const commitChanged = commitBefore && data.current_commit !== commitBefore;
                            const noUpdateNeeded = !commitBefore; // unknown baseline
                            if (commitChanged || noUpdateNeeded || attempts >= 25) {
                                setStatus(data);
                                clearInterval(interval);
                                setUpdating(false);
                                setMessage({ type: 'success', text: `✓ Update complete! Running commit ${data.current_commit}.` });
                            }
                            // else: commit hasn't changed yet — service may still be rebuilding
                        }
                    } catch {
                        // Service is restarting — keep polling
                    }

                    if (attempts >= 30) {
                        clearInterval(interval);
                        setUpdating(false);
                        setMessage({ type: 'info', text: 'Update triggered. Refresh the page to confirm the new version is running.' });
                    }
                }, 4000);
            } else {
                setMessage({ type: 'error', text: 'Failed to trigger update process' });
                setUpdating(false);
            }
        } catch (err) {
            console.error('Error applying update:', err);
            setMessage({ type: 'error', text: 'Network error triggering update' });
            setUpdating(false);
        }
    };

    return (
        <div className="update-section">
            {message.text && (
                <div className={`alert ${message.type === 'success' ? 'alert-success' : message.type === 'error' ? 'alert-danger' : 'alert-info'}`}>
                    {message.type === 'success' ? <CheckCircle size={16} /> : message.type === 'error' ? <AlertCircle size={16} /> : <Loader2 size={16} className="spin" />}
                    {message.text}
                </div>
            )}

            <div className="update-branch-selector">
                <label className="input-label">Target Branch</label>
                <div className="branch-options">
                    <button
                        type="button"
                        className={`branch-btn ${selectedBranch === 'main' ? 'active' : ''}`}
                        onClick={() => setSelectedBranch('main')}
                    >
                        <GitBranch size={16} />
                        Main (Stable)
                    </button>
                    <button
                        type="button"
                        className={`branch-btn ${selectedBranch === 'Dev' ? 'active' : ''}`}
                        onClick={() => setSelectedBranch('Dev')}
                    >
                        <GitBranch size={16} />
                        Dev (Development)
                    </button>
                </div>
            </div>

            {status && (
                <div className="update-status-info">
                    <div className="status-row">
                        <span>Current Branch:</span>
                        <strong>{status.current_branch}</strong>
                    </div>
                    <div className="status-row">
                        <span>Installed Commit:</span>
                        <code className="commit-hash">{status.current_commit}</code>
                    </div>
                    <div className="status-row">
                        <span>Latest Commit on {selectedBranch}:</span>
                        <code className="commit-hash">{status.latest_commit}</code>
                    </div>
                    <div className="status-row">
                        <span>Status:</span>
                        {status.update_available ? (
                            <span className="badge badge-warning">{status.behind_count} commit(s) behind</span>
                        ) : (
                            <span className="badge badge-success">Up to date</span>
                        )}
                    </div>
                    {status.last_checked && (
                        <span className="form-hint">Last checked: {new Date(status.last_checked).toLocaleTimeString()}</span>
                    )}
                </div>
            )}

            <div className="update-actions">
                <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => fetchStatus(selectedBranch)}
                    disabled={checking || updating}
                >
                    <RefreshCw size={16} className={checking ? 'spin' : ''} />
                    Check for Updates
                </button>
                <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => setShowUpdateModal(true)}
                    disabled={checking || updating}
                >
                    {updating ? <Loader2 size={16} className="spin" /> : <Download size={16} />}
                    {status && status.update_available ? 'Update Software' : 'Rebuild / Force Update'}
                </button>
            </div>

            <ConfirmModal
                isOpen={showUpdateModal}
                title={`Update SoftRouter (${selectedBranch} branch)`}
                message={`Are you sure you want to update SoftRouter using branch "${selectedBranch}"? The system will back up configs, pull the latest code, rebuild the application, and restart services.`}
                onConfirm={handleApplyUpdate}
                onCancel={() => setShowUpdateModal(false)}
                confirmText="Update Now"
                danger={false}
            />
        </div>
    );
};

export default Settings;
