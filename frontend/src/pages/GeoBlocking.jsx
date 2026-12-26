import React, { useEffect, useState } from 'react';
import {
    AlertCircle,
    AlertTriangle,
    Ban,
    Check,
    CheckCircle,
    Globe,
    Plus,
    Save,
    Shield,
    ShieldCheck,
    X,
} from 'lucide-react';
import './GeoBlocking.css';
import { API_ENDPOINTS, apiRequest } from '../apiConfig';

// Preset countries tailored to each list type for quick one-click selection.
const BLOCKLIST_PRESETS = [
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

const ALLOWLIST_PRESETS = [
    { code: 'US', name: 'United States' },
    { code: 'CA', name: 'Canada' },
    { code: 'GB', name: 'United Kingdom' },
    { code: 'AU', name: 'Australia' },
    { code: 'DE', name: 'Germany' },
    { code: 'FR', name: 'France' },
    { code: 'NL', name: 'Netherlands' },
    { code: 'JP', name: 'Japan' },
    { code: 'CH', name: 'Switzerland' },
    { code: 'SE', name: 'Sweden' },
];

const COUNTRY_NAME_MAP = Object.fromEntries(
    [
        ...BLOCKLIST_PRESETS,
        ...ALLOWLIST_PRESETS,
        { code: 'BR', name: 'Brazil' },
        { code: 'DK', name: 'Denmark' },
        { code: 'ES', name: 'Spain' },
        { code: 'FI', name: 'Finland' },
        { code: 'IE', name: 'Ireland' },
        { code: 'IN', name: 'India' },
        { code: 'IT', name: 'Italy' },
        { code: 'KR', name: 'South Korea' },
        { code: 'MX', name: 'Mexico' },
        { code: 'NO', name: 'Norway' },
        { code: 'NZ', name: 'New Zealand' },
        { code: 'PL', name: 'Poland' },
        { code: 'SG', name: 'Singapore' },
    ].map((entry) => [entry.code, entry.name])
);

const DEFAULT_CONFIG = {
    enabled: false,
    blockedCountries: [],
    allowedCountries: [],
    allowPrivateIPs: true,
    mode: 'blocklist',
};

function normalizeLoadedConfig(data) {
    return {
        enabled: Boolean(data?.enabled),
        blockedCountries: Array.isArray(data?.blockedCountries) ? data.blockedCountries : [],
        allowedCountries: Array.isArray(data?.allowedCountries) ? data.allowedCountries : [],
        allowPrivateIPs: data?.allowPrivateIPs ?? true,
        mode: data?.mode === 'allowlist' ? 'allowlist' : 'blocklist',
    };
}

function CountryListCard({
    listKey,
    modeValue,
    title,
    subtitle,
    emptyText,
    presets,
    countries,
    isActive,
    onSelectMode,
    onToggleCountry,
    onAddCustomCountry,
    onRemoveCountry,
    onClearList,
}) {
    const [customCode, setCustomCode] = useState('');
    const [inputError, setInputError] = useState('');

    const inputId = `geo-custom-${listKey}`;
    const hintId = `geo-hint-${listKey}`;
    const errId = `geo-error-${listKey}`;
    const headingId = `geo-heading-${listKey}`;
    const isAllowlist = modeValue === 'allowlist';
    const IconComponent = isAllowlist ? ShieldCheck : Ban;

    const handleCustomSubmit = (e) => {
        e.preventDefault();
        const code = customCode.trim().toUpperCase();
        if (!/^[A-Z]{2}$/.test(code)) {
            setInputError('Enter a valid 2-letter ISO code (A-Z, e.g., BR).');
            return;
        }
        onAddCustomCountry(listKey, code);
        setCustomCode('');
        setInputError('');
    };

    const formatCountryLabel = (code) =>
        COUNTRY_NAME_MAP[code] ? `${code} — ${COUNTRY_NAME_MAP[code]}` : code;

    return (
        <article
            aria-labelledby={headingId}
            className={`glass-panel geo-list-card ${isAllowlist ? 'is-allowlist' : 'is-blocklist'} ${isActive ? 'is-active' : 'is-standby'}`}
        >
            <header className="geo-list-header">
                <div className="geo-list-title-wrap">
                    <div className="geo-list-title-row">
                        <IconComponent size={20} className="geo-list-icon" aria-hidden="true" />
                        <h3 id={headingId}>{title}</h3>
                    </div>
                    <p className="geo-list-subtitle">{subtitle}</p>
                </div>

                <div className="geo-list-badges">
                    <span className={`badge ${isActive ? (isAllowlist ? 'badge-success' : 'badge-primary') : 'badge-neutral'}`}>
                        {isActive ? 'Active List' : 'Standby'}
                    </span>
                    <span className="badge badge-neutral">
                        {countries.length} {countries.length === 1 ? 'country' : 'countries'}
                    </span>
                </div>
            </header>

            <section className="geo-list-section" aria-label={`${title} selections`}>
                <div className="geo-section-toolbar">
                    <span className="geo-section-label">Selected Countries</span>
                    <div className="geo-section-actions">
                        {!isActive && (
                            <button
                                type="button"
                                className="btn btn-secondary btn-sm"
                                onClick={() => onSelectMode(modeValue)}
                            >
                                Set Active
                            </button>
                        )}
                        {countries.length > 0 && (
                            <button
                                type="button"
                                className="btn btn-outline-danger btn-sm"
                                onClick={() => onClearList(listKey)}
                            >
                                Clear
                            </button>
                        )}
                    </div>
                </div>

                {countries.length === 0 ? (
                    <p className="geo-empty-state">{emptyText}</p>
                ) : (
                    <ul className="geo-tag-list">
                        {countries.map((code) => {
                            const label = formatCountryLabel(code);
                            return (
                                <li key={code} className="geo-country-tag">
                                    <span className="geo-tag-code">{code}</span>
                                    {COUNTRY_NAME_MAP[code] && (
                                        <span className="geo-tag-name">{COUNTRY_NAME_MAP[code]}</span>
                                    )}
                                    <button
                                        type="button"
                                        className="geo-tag-remove"
                                        onClick={() => onRemoveCountry(listKey, code)}
                                        aria-label={`Remove ${label} from ${title}`}
                                    >
                                        <X size={13} aria-hidden="true" />
                                    </button>
                                </li>
                            );
                        })}
                    </ul>
                )}
            </section>

            <section className="geo-list-section" aria-label={`${title} quick add`}>
                <span className="geo-section-label">Quick Add</span>
                <div className="geo-preset-grid">
                    {presets.map((country) => {
                        const selected = countries.includes(country.code);
                        return (
                            <button
                                key={country.code}
                                type="button"
                                aria-pressed={selected}
                                className={`geo-preset-btn ${selected ? 'selected' : ''}`}
                                onClick={() => onToggleCountry(listKey, country.code)}
                            >
                                <span className="geo-preset-code">
                                    {selected && <Check size={12} aria-hidden="true" />}
                                    {country.code}
                                </span>
                                <span className="geo-preset-name">{country.name}</span>
                            </button>
                        );
                    })}
                </div>
            </section>

            <footer className="geo-list-footer">
                <form className="geo-custom-form" onSubmit={handleCustomSubmit} noValidate>
                    <label htmlFor={inputId} className="geo-custom-label">
                        Add Custom ISO Country Code
                    </label>
                    <span id={hintId} className="geo-input-hint">
                        2-letter ISO 3166-1 alpha-2 code (e.g., BR, SG, PL).
                    </span>
                    <div className="geo-custom-controls">
                        <input
                            id={inputId}
                            type="text"
                            maxLength={2}
                            autoComplete="off"
                            spellCheck={false}
                            placeholder="ISO (e.g. BR)"
                            className="form-input geo-country-input"
                            aria-describedby={inputError ? `${hintId} ${errId}` : hintId}
                            aria-invalid={inputError ? 'true' : undefined}
                            value={customCode}
                            onChange={(e) => {
                                setCustomCode(e.target.value.toUpperCase());
                                if (inputError) setInputError('');
                            }}
                        />
                        <button type="submit" className="btn btn-secondary">
                            <Plus size={16} aria-hidden="true" />
                            Add
                        </button>
                    </div>
                    {inputError && (
                        <span id={errId} className="geo-field-error" role="alert">
                            {inputError}
                        </span>
                    )}
                </form>
            </footer>
        </article>
    );
}

const GeoBlocking = () => {
    const [config, setConfig] = useState(DEFAULT_CONFIG);
    const [loading, setLoading] = useState(true);
    const [saving, setSaving] = useState(false);
    const [message, setMessage] = useState(null);

    const fetchConfig = async () => {
        setLoading(true);
        try {
            const data = await apiRequest(
                API_ENDPOINTS.GEOBLOCKING_CONFIG,
                {},
                'Failed to load GeoBlocking configuration'
            );
            setConfig(normalizeLoadedConfig(data));
        } catch (err) {
            setMessage({ type: 'error', text: err.message || 'Failed to load GeoBlocking configuration' });
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        fetchConfig();
    }, []);

    const handleModeChange = (nextMode) => {
        setMessage(null);
        setConfig((prev) => ({
            ...prev,
            mode: nextMode === 'allowlist' ? 'allowlist' : 'blocklist',
        }));
    };

    const toggleCountry = (listKey, code) => {
        setMessage(null);
        setConfig((prev) => {
            const current = prev[listKey] || [];
            const exists = current.includes(code);
            return {
                ...prev,
                [listKey]: exists ? current.filter((c) => c !== code) : [...current, code],
            };
        });
    };

    const addCustomCountry = (listKey, code) => {
        setMessage(null);
        setConfig((prev) => {
            const current = prev[listKey] || [];
            if (current.includes(code)) {
                return prev;
            }
            return {
                ...prev,
                [listKey]: [...current, code],
            };
        });
    };

    const removeCountry = (listKey, code) => {
        setMessage(null);
        setConfig((prev) => ({
            ...prev,
            [listKey]: (prev[listKey] || []).filter((c) => c !== code),
        }));
    };

    const clearList = (listKey) => {
        setMessage(null);
        setConfig((prev) => ({
            ...prev,
            [listKey]: [],
        }));
    };

    const saveConfig = async () => {
        if (config.enabled && config.mode === 'allowlist' && config.allowedCountries.length === 0) {
            setMessage({
                type: 'error',
                text: 'Whitelist mode requires at least one allowed country when GeoBlocking is enabled.',
            });
            return;
        }

        setSaving(true);
        setMessage(null);

        try {
            await apiRequest(
                API_ENDPOINTS.GEOBLOCKING_CONFIG,
                {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(config),
                },
                'Failed to update GeoBlocking configuration'
            );
            const activeLabel = config.mode === 'allowlist' ? 'Whitelist (Allowlist)' : 'Blacklist (Blocklist)';
            setMessage({
                type: 'success',
                text: config.enabled
                    ? `GeoBlocking saved and applied using ${activeLabel}.`
                    : 'GeoBlocking configuration saved (currently disabled).',
            });
        } catch (err) {
            setMessage({ type: 'error', text: err.message || 'Failed to update GeoBlocking configuration' });
        } finally {
            setSaving(false);
        }
    };

    const isAllowlistActive = config.mode === 'allowlist';
    const activeCount = isAllowlistActive
        ? config.allowedCountries.length
        : config.blockedCountries.length;

    return (
        <div className="geoblocking-page">
            <div className="page-header">
                <div className="title-area">
                    <Globe className="title-icon" size={28} aria-hidden="true" />
                    <div>
                        <h2>GeoBlocking</h2>
                        <span className="subtitle">
                            Maintain separate country Blacklist and Whitelist policies and choose which list enforces WAN traffic
                        </span>
                    </div>
                </div>

                <div className="header-actions">
                    <span className={`badge ${config.enabled ? 'badge-success' : 'badge-neutral'}`}>
                        {config.enabled ? `Active: ${isAllowlistActive ? 'Whitelist' : 'Blacklist'}` : 'Disabled'}
                    </span>
                    <div className="geo-master-toggle">
                        <label className="switch">
                            <input
                                id="geoblocking-enabled"
                                type="checkbox"
                                checked={config.enabled}
                                onChange={() => {
                                    setMessage(null);
                                    setConfig((prev) => ({ ...prev, enabled: !prev.enabled }));
                                }}
                            />
                            <span className="slider round" />
                        </label>
                        <label htmlFor="geoblocking-enabled" className="geo-master-label">
                            Enable GeoBlocking
                        </label>
                    </div>
                </div>
            </div>

            {message && (
                <div
                    role={message.type === 'error' ? 'alert' : 'status'}
                    aria-live={message.type === 'error' ? 'assertive' : 'polite'}
                    className={`alert ${message.type === 'error' ? 'alert-danger' : 'alert-success'}`}
                >
                    {message.type === 'error'
                        ? <AlertCircle size={18} aria-hidden="true" />
                        : <CheckCircle size={18} aria-hidden="true" />}
                    <span>{message.text}</span>
                </div>
            )}

            {loading ? (
                <div className="glass-panel geo-loading" role="status" aria-live="polite">
                    Loading GeoBlocking configuration...
                </div>
            ) : (
                <div className="geo-content">
                    <fieldset className="glass-panel form-fieldset geo-mode-panel">
                        <legend className="geo-panel-legend">
                            <Shield size={18} aria-hidden="true" />
                            Functional List (Active Mode)
                        </legend>
                        <div className="geo-mode-body">
                            <p className="geo-panel-desc">
                                Both lists are saved independently. Choose which list the firewall enforces on inbound WAN traffic:
                            </p>

                            <div className="geo-mode-grid">
                                <label className="geo-mode-card">
                                    <input
                                        type="radio"
                                        name="geoblocking-mode"
                                        value="blocklist"
                                        checked={config.mode === 'blocklist'}
                                        onChange={() => handleModeChange('blocklist')}
                                    />
                                    <div className="geo-mode-card-body">
                                        <div className="geo-mode-card-top">
                                            <span className="geo-mode-card-title">
                                                <Ban size={16} aria-hidden="true" />
                                                Blacklist (Block Selected)
                                            </span>
                                            <span className={`badge ${config.mode === 'blocklist' ? 'badge-primary' : 'badge-neutral'}`}>
                                                {config.blockedCountries.length} selected
                                            </span>
                                        </div>
                                        <span className="geo-mode-card-desc">
                                            Drop inbound WAN traffic from countries in your Blacklist and allow all other countries.
                                        </span>
                                    </div>
                                </label>

                                <label className="geo-mode-card">
                                    <input
                                        type="radio"
                                        name="geoblocking-mode"
                                        value="allowlist"
                                        checked={config.mode === 'allowlist'}
                                        onChange={() => handleModeChange('allowlist')}
                                    />
                                    <div className="geo-mode-card-body">
                                        <div className="geo-mode-card-top">
                                            <span className="geo-mode-card-title">
                                                <ShieldCheck size={16} aria-hidden="true" />
                                                Whitelist (Allow Only Selected)
                                            </span>
                                            <span className={`badge ${config.mode === 'allowlist' ? 'badge-success' : 'badge-neutral'}`}>
                                                {config.allowedCountries.length} selected
                                            </span>
                                        </div>
                                        <span className="geo-mode-card-desc">
                                            Block all inbound WAN traffic except countries in your Whitelist (best for VPNs and port forwards).
                                        </span>
                                    </div>
                                </label>
                            </div>
                        </div>
                    </fieldset>

                    {isAllowlistActive && config.allowedCountries.length === 0 && (
                        <div className="alert alert-warning" role="status">
                            <AlertTriangle size={18} aria-hidden="true" />
                            <span>
                                Whitelist mode is selected, but your Whitelist is empty. Add at least one country (such as your home country) before saving with GeoBlocking enabled.
                            </span>
                        </div>
                    )}

                    <div className="geo-dual-grid">
                        <CountryListCard
                            listKey="blockedCountries"
                            modeValue="blocklist"
                            title="Blacklist (Blocked Countries)"
                            subtitle="Countries dropped on WAN when Blacklist mode is active."
                            emptyText="No countries in Blacklist yet. Add risky regions below."
                            presets={BLOCKLIST_PRESETS}
                            countries={config.blockedCountries}
                            isActive={config.mode === 'blocklist'}
                            onSelectMode={handleModeChange}
                            onToggleCountry={toggleCountry}
                            onAddCustomCountry={addCustomCountry}
                            onRemoveCountry={removeCountry}
                            onClearList={clearList}
                        />

                        <CountryListCard
                            listKey="allowedCountries"
                            modeValue="allowlist"
                            title="Whitelist (Allowed Countries)"
                            subtitle="Countries allowed on WAN when Whitelist mode is active."
                            emptyText="No countries in Whitelist yet. Add trusted countries (e.g., US, CA) below."
                            presets={ALLOWLIST_PRESETS}
                            countries={config.allowedCountries}
                            isActive={config.mode === 'allowlist'}
                            onSelectMode={handleModeChange}
                            onToggleCountry={toggleCountry}
                            onAddCustomCountry={addCustomCountry}
                            onRemoveCountry={removeCountry}
                            onClearList={clearList}
                        />
                    </div>

                    <div className="glass-panel geo-settings-card">
                        <div className="geo-private-option">
                            <label htmlFor="allow-private-ips" className="checkbox-label">
                                <input
                                    id="allow-private-ips"
                                    type="checkbox"
                                    checked={config.allowPrivateIPs}
                                    onChange={(e) => {
                                        setMessage(null);
                                        setConfig((prev) => ({ ...prev, allowPrivateIPs: e.target.checked }));
                                    }}
                                />
                                <span>Allow Private / RFC1918 IP Ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)</span>
                            </label>
                            <p className="geo-option-note">
                                Recommended. Skips private networks inside GeoBlocking while preserving LAN, Guest/IoT isolation, and WAN firewall policy.
                            </p>
                        </div>

                        {isAllowlistActive && (
                            <div className="info-box geo-allowlist-note">
                                <ShieldCheck size={16} className="geo-note-icon" aria-hidden="true" />
                                <span>
                                    <strong>Whitelist Safeguards:</strong> Outbound connection replies (router updates, DNS, web browsing), LAN/VLAN traffic, DHCPv4 leases, and IPv6 neighbor discovery stay permitted automatically. Unsolicited inbound WAN connections to VPNs or port forwards require a Whitelist country.
                                </span>
                            </div>
                        )}

                        <div className="geo-apply-row">
                            <span className="geo-apply-summary">
                                <strong>How it works:</strong> IP ranges for the active list ({activeCount} {activeCount === 1 ? 'country' : 'countries'}) are fetched from ipdeny.com and applied atomically to nftables.
                            </span>
                            <button
                                type="button"
                                className="btn btn-primary"
                                onClick={saveConfig}
                                disabled={saving}
                            >
                                <Save size={16} aria-hidden="true" />
                                {saving ? 'Saving & Applying...' : 'Save & Apply'}
                            </button>
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
};

export default GeoBlocking;
