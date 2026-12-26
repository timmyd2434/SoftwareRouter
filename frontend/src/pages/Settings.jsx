import React, { useState, useEffect } from 'react';
import { Settings as SettingsIcon, Shield, Cloud, Terminal, Save, Lock, User, CheckCircle, AlertCircle, Loader2, Globe, RotateCcw, Trash2, Download, GitBranch, RefreshCw } from 'lucide-react';
import { API_ENDPOINTS, authFetch, readApiError } from '../apiConfig';
import { STORAGE_KEYS, getStorageItem, setStorageItem, removeStorageItem, sanitizeHttpUrl } from '../utils/storage';
import BackupRestore from './settings/BackupRestore';
import SessionManagement from './settings/SessionManagement';
import SystemUpdate from './settings/SystemUpdate';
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
                const loadedUnifiUrl = sanitizeHttpUrl(data.unifi_url || '');
                setUnifiUrl(loadedUnifiUrl);
                setStorageItem(STORAGE_KEYS.UNIFI_URL, loadedUnifiUrl);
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
                const safeUrl = sanitizeHttpUrl(trimmed);
                setUnifiUrl(safeUrl);
                setStorageItem(STORAGE_KEYS.UNIFI_URL, safeUrl);
                window.dispatchEvent(new CustomEvent('sr-settings-updated', { detail: { unifi_url: safeUrl } }));
                setMessage({ type: 'success', text: 'UniFi Controller URL saved successfully' });
            } else {
                setMessage({ type: 'error', text: await readApiError(res, 'Failed to save UniFi Controller URL') });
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
                removeStorageItem(STORAGE_KEYS.USER);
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
                                defaultValue={getStorageItem(STORAGE_KEYS.THEME, 'slate')}
                                onChange={(e) => {
                                    const theme = e.target.value;
                                    setStorageItem(STORAGE_KEYS.THEME, theme);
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

                {/* System Update */}
                <div className="settings-card glass-panel">
                    <div className="card-header">
                        <Download size={20} className="header-icon" />
                        <h3>Software Update</h3>
                    </div>
                    <SystemUpdate />
                </div>

                {/* Backup & Restore */}
                <div className="settings-card settings-card-wide glass-panel">
                    <div className="card-header">
                        <Save size={20} className="header-icon" />
                        <h3>Backup & Restore</h3>
                    </div>
                    <BackupRestore />
                </div>

                {/* Session Management */}
                <div className="settings-card settings-card-wide glass-panel">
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


export default Settings;
