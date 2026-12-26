import React from 'react';
import { CheckCircle, RefreshCw, Loader2, AlertCircle } from 'lucide-react';

const DDNSTab = ({
    ddnsConfig, setDdnsConfig, savingDdns, verifyingDdns, syncingDdns,
    handleSaveDDNS, handleVerifyDDNS, handleSyncDDNS,
}) => (
                <div className="vpn-grid">
                    <div className="clients-section glass-panel">
                        <div className="card-header">
                            <h3>Cloudflare Dynamic DNS</h3>
                            <div className="flex-center gap-sm">
                                <button
                                    type="button"
                                    className="btn btn-sm btn-secondary"
                                    onClick={handleVerifyDDNS}
                                    disabled={verifyingDdns}
                                >
                                    {verifyingDdns ? <Loader2 size={16} className="spin" /> : <CheckCircle size={16} />}
                                    Verify Token
                                </button>
                                <button
                                    type="button"
                                    className="btn btn-sm btn-secondary"
                                    onClick={handleSyncDDNS}
                                    disabled={syncingDdns}
                                >
                                    {syncingDdns ? <Loader2 size={16} className="spin" /> : <RefreshCw size={16} />}
                                    Sync Now
                                </button>
                            </div>
                        </div>
                        <form onSubmit={handleSaveDDNS} className="ddns-form">
                            <label className="form-check">
                                <input
                                    className="form-check-input"
                                    type="checkbox"
                                    checked={ddnsConfig.enabled}
                                    onChange={e => setDdnsConfig({ ...ddnsConfig, enabled: e.target.checked })}
                                />
                                <span>Enable automatic Cloudflare DDNS updates</span>
                            </label>
                            <div className="form-group">
                                <label>Record Name (FQDN)</label>
                                <input
                                    className="form-input"
                                    type="text"
                                    placeholder="vpn.example.com"
                                    value={ddnsConfig.record_name}
                                    onChange={e => setDdnsConfig({ ...ddnsConfig, record_name: e.target.value })}
                                    required
                                />
                            </div>
                            <div className="form-group">
                                <label>Cloudflare API Token (Zone:DNS:Edit)</label>
                                <input
                                    className="form-input"
                                    type="password"
                                    placeholder="Paste Cloudflare API Token (not Global API Key)"
                                    value={ddnsConfig.api_token}
                                    onChange={e => setDdnsConfig({ ...ddnsConfig, api_token: e.target.value })}
                                />
                            </div>
                            <div className="form-group">
                                <label>Zone ID (optional — leave blank to auto-resolve from domain)</label>
                                <input
                                    className="form-input"
                                    type="text"
                                    placeholder="Leave blank to auto-resolve (do not enter Account ID)"
                                    value={ddnsConfig.zone_id}
                                    onChange={e => setDdnsConfig({ ...ddnsConfig, zone_id: e.target.value })}
                                />
                            </div>
                            <div className="form-row">
                                <div className="form-group">
                                    <label>Check Interval (minutes)</label>
                                    <input
                                        className="form-input"
                                        type="number"
                                        min="1"
                                        max="1440"
                                        value={ddnsConfig.interval_minutes}
                                        onChange={e => setDdnsConfig({ ...ddnsConfig, interval_minutes: parseInt(e.target.value, 10) || 5 })}
                                    />
                                </div>
                                <div className="form-group">
                                    <label>TTL (1 = Auto)</label>
                                    <input
                                        className="form-input"
                                        type="number"
                                        min="1"
                                        max="86400"
                                        value={ddnsConfig.ttl}
                                        onChange={e => setDdnsConfig({ ...ddnsConfig, ttl: parseInt(e.target.value, 10) || 1 })}
                                    />
                                </div>
                            </div>
                            <label className="form-check">
                                <input
                                    className="form-check-input"
                                    type="checkbox"
                                    checked={ddnsConfig.sync_vpn_endpoint}
                                    onChange={e => setDdnsConfig({ ...ddnsConfig, sync_vpn_endpoint: e.target.checked })}
                                />
                                <span>Use this hostname as the WireGuard / OpenVPN endpoint</span>
                            </label>
                            <label className="form-check">
                                <input
                                    className="form-check-input"
                                    type="checkbox"
                                    checked={ddnsConfig.proxied}
                                    onChange={e => setDdnsConfig({ ...ddnsConfig, proxied: e.target.checked })}
                                />
                                <span>Cloudflare Proxied (keep unchecked for UDP WireGuard/OpenVPN)</span>
                            </label>
                            <button type="submit" className="btn btn-primary btn-block" disabled={savingDdns}>
                                {savingDdns ? 'Saving...' : 'Save DDNS Settings'}
                            </button>
                        </form>
                    </div>

                    <div className="vpn-info-section">
                        <div className="info-card glass-panel">
                            <div className="card-header">
                                <h3>Sync Status</h3>
                            </div>
                            <div className="status-stats">
                                <div className="stat-row">
                                    <span>Status</span>
                                    <strong>{ddnsConfig.last_status || 'Not synced yet'}</strong>
                                </div>
                                <div className="stat-row">
                                    <span>Public IPv4</span>
                                    <strong>{ddnsConfig.last_ip || '---'}</strong>
                                </div>
                                <div className="stat-row">
                                    <span>Last Updated</span>
                                    <strong>{ddnsConfig.last_updated || '---'}</strong>
                                </div>
                                <div className="stat-row stat-row-last">
                                    <span>Zone ID</span>
                                    <strong>{ddnsConfig.zone_id || 'Auto'}</strong>
                                </div>
                            </div>
                            {ddnsConfig.last_error && (
                                <div className="alert alert-danger mt-4 mb-0">
                                    <AlertCircle size={16} /> {ddnsConfig.last_error}
                                </div>
                            )}
                        </div>
                    </div>
                </div>
);

export default DDNSTab;
