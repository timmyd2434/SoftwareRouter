import React, { useEffect, useState } from 'react';
import { Shield, Globe, Plus, X, Download } from 'lucide-react';
import './GeoBlocking.css';
import { API_ENDPOINTS, authFetch } from '../apiConfig';

// Common countries for geoblocking (pre-populated for convenience)
const COMMON_COUNTRIES = [
    { code: 'CN', name: 'China' },
    { code: 'RU', name: 'Russia' },
    { code: 'KP', name: 'North Korea' },
    { code: 'IR', name: 'Iran' },
    { code: 'SY', name: 'Syria' },
    { code: 'CU', name: 'Cuba' },
    { code: 'SD', name: 'Sudan' },
    { code: 'VE', name: 'Venezuela' },
    { code: 'BY', name: 'Belarus' },
    { code: 'MM', name: 'Myanmar' },
];

const GeoBlocking = () => {
    const [config, setConfig] = useState({
        enabled: false,
        blockedCountries: [],
        allowPrivateIPs: true,
        mode: 'blocklist'
    });
    const [saving, setSaving] = useState(false);
    const [message, setMessage] = useState(null);
    const [customCountry, setCustomCountry] = useState('');

    // Fetch configuration
    const fetchConfig = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.GEOBLOCKING_CONFIG);
            const data = await res.json();
            setConfig(data);
        } catch (err) {
            console.error("Failed to fetch config:", err);
        }
    };

    useEffect(() => {
        fetchConfig();
    }, []);

    // Save configuration
    const saveConfig = async () => {
        setSaving(true);
        setMessage(null);

        try {
            const res = await authFetch(API_ENDPOINTS.GEOBLOCKING_CONFIG, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(config)
            });

            if (res.ok) {
                setMessage({ type: 'success', text: '✓ GeoBlocking configuration saved and applied!' });
                setTimeout(() => setMessage(null), 5000);
            } else {
                const text = await res.text();
                setMessage({ type: 'error', text: `Failed: ${text}` });
            }
        } catch (err) {
            setMessage({ type: 'error', text: `Error: ${err.message}` });
        } finally {
            setSaving(false);
        }
    };

    // Add country to blocked list
    const addCountry = (countryCode) => {
        if (!countryCode || config.blockedCountries.includes(countryCode.toUpperCase())) {
            return;
        }

        setConfig({
            ...config,
            blockedCountries: [...config.blockedCountries, countryCode.toUpperCase()]
        });
        setCustomCountry('');
    };

    // Remove country from blocked list
    const removeCountry = (countryCode) => {
        setConfig({
            ...config,
            blockedCountries: config.blockedCountries.filter(c => c !== countryCode)
        });
    };

    // Toggle enabled
    const toggleEnabled = () => {
        setConfig({ ...config, enabled: !config.enabled });
    };

    return (
        <div className="geoblocking-container">
            <div className="page-header">
                <div>
                    <h1 className="page-title">
                        <Globe size={28} className="title-icon" />
                        GeoBlocking
                    </h1>
                    <p className="page-subtitle">Block traffic from specific countries</p>
                </div>
                <div className="flex-center gap-sm">
                    <label className="switch">
                        <input
                            type="checkbox"
                            checked={config.enabled}
                            onChange={toggleEnabled}
                        />
                        <span className="slider"></span>
                    </label>
                    <span className="font-medium">
                        {config.enabled ? 'Enabled' : 'Disabled'}
                    </span>
                </div>
            </div>

            {message && (
                <div className={`alert ${message.type === 'success' ? 'alert-success' : 'alert-danger'}`}>
                    {message.text}
                </div>
            )}

            {/* Configuration Panel */}
            <div className="glass-panel mb-6">
                <div className="panel-body">
                    <h3 className="mb-4">
                        Blocked Countries ({config.blockedCountries.length})
                    </h3>

                    {/* Selected Countries */}
                    {config.blockedCountries.length > 0 && (
                        <div className="selected-countries">
                            {config.blockedCountries.map(code => (
                                <div key={code} className="country-chip">
                                    <Shield size={14} />
                                    <span>{code}</span>
                                    <button
                                        className="chip-remove"
                                        onClick={() => removeCountry(code)}
                                        title="Remove country"
                                    >
                                        <X size={14} />
                                    </button>
                                </div>
                            ))}
                        </div>
                    )}

                    {config.blockedCountries.length === 0 && (
                        <div className="empty-state-inline">
                            <p>No countries blocked</p>
                        </div>
                    )}

                    {/* Quick Add Common Countries */}
                    <div className="mt-4">
                        <label className="geo-field-label">
                            Quick Add Common Countries
                        </label>
                        <div className="common-countries-grid">
                            {COMMON_COUNTRIES.map(country => (
                                <button
                                    key={country.code}
                                    className={`country-btn ${config.blockedCountries.includes(country.code) ? 'selected' : ''}`}
                                    onClick={() => {
                                        if (config.blockedCountries.includes(country.code)) {
                                            removeCountry(country.code);
                                        } else {
                                            addCountry(country.code);
                                        }
                                    }}
                                >
                                    {country.blockedCountries?.includes(country.code) ? '✓ ' : ''}
                                    {country.name} ({country.code})
                                </button>
                            ))}
                        </div>
                    </div>

                    {/* Add Custom Country */}
                    <div className="mt-4">
                        <label className="geo-field-label">
                            Add Custom Country (ISO Code)
                        </label>
                        <div className="flex-center gap-sm">
                            <input
                                type="text"
                                className="form-input geo-country-input"
                                placeholder="US, GB, DE, etc."
                                value={customCountry}
                                onChange={(e) => setCustomCountry(e.target.value.toUpperCase().substring(0, 2))}
                                onKeyPress={(e) => {
                                    if (e.key === 'Enter') {
                                        addCountry(customCountry);
                                    }
                                }}
                            />
                            <button
                                type="button"
                                className="btn btn-primary"
                                onClick={() => addCountry(customCountry)}
                                disabled={!customCountry || customCountry.length !== 2}
                            >
                                <Plus size={18} />
                                Add
                            </button>
                        </div>
                        <small className="form-hint mt-2">
                            Use 2-letter ISO 3166-1 country codes (e.g., US, GB, CN, RU)
                        </small>
                    </div>

                    {/* Options */}
                    <div className="divider-top">
                        <h4 className="mb-4">Options</h4>

                        <label className="checkbox-label">
                            <input
                                type="checkbox"
                                checked={config.allowPrivateIPs}
                                onChange={(e) => setConfig({ ...config, allowPrivateIPs: e.target.checked })}
                            />
                            <span>Allow private/local IP addresses (RFC1918)</span>
                        </label>

                        <div className="mt-4">
                            <label className="geo-field-label">Mode</label>
                            <select
                                className="form-select geo-mode-select"
                                value={config.mode}
                                onChange={(e) => setConfig({ ...config, mode: e.target.value })}
                            >
                                <option value="blocklist">Blocklist (Block selected countries)</option>
                                <option value="allowlist">Allowlist (Only allow selected countries)</option>
                            </select>
                        </div>
                    </div>

                    {/* Info Box */}
                    <div className="info-box mt-4">
                        <strong>How it works:</strong> IP ranges for selected countries are automatically downloaded from ipdeny.com
                        when you save. Firewall rules are applied immediately. Country IP lists are cached locally.
                    </div>

                    {/* Save Button */}
                    <div className="mt-6 flex-center gap-md">
                        <button
                            type="button"
                            className="btn btn-primary geo-apply-btn"
                            onClick={saveConfig}
                            disabled={saving}
                        >
                            {saving ? 'Applying...' : 'Apply Changes'}
                        </button>
                        {config.blockedCountries.length > 0 && (
                            <button
                                type="button"
                                className="btn btn-secondary"
                                onClick={() => setConfig({ ...config, blockedCountries: [] })}
                            >
                                Clear All
                            </button>
                        )}
                    </div>
                </div>
            </div>

            {/* Warning Box */}
            {config.mode === 'allowlist' && (
                <div className="alert alert-warning">
                    <strong>⚠️ Allowlist Mode Warning:</strong> In allowlist mode, ALL traffic except from selected countries will be blocked.
                    Make sure you include your own country to avoid locking yourself out!
                </div>
            )}
        </div>
    );
};

export default GeoBlocking;
