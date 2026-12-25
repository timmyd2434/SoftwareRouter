import React, { useState, useEffect } from 'react';
import { Trash2, Plus, Save, X, ShieldAlert, Sliders, Activity, Play, Power, FileText } from 'lucide-react';
import { API_ENDPOINTS, authFetch } from '../apiConfig';
import './PortForwarding.css';
import './GuestAccess.css';

// The backend answers validation problems with plain text and system errors with JSON.
const readError = async (response, fallback) => {
    try {
        const text = (await response.text()).trim();
        if (!text) return fallback;
        try {
            const json = JSON.parse(text);
            return json.message || json.error || fallback;
        } catch {
            return text;
        }
    } catch {
        return fallback;
    }
};

const isLocallyAdministeredMAC = (mac) => {
    const hex = (mac || '').trim().replace(/[:-]/g, '');
    if (!/^[0-9a-fA-F]{12}$/.test(hex)) return false;
    const firstByte = parseInt(hex.slice(0, 2), 16);
    return (firstByte & 0x02) !== 0 && (firstByte & 0x01) === 0;
};

const InfoTip = ({ text, label = 'More info' }) => (
    <span className="info-tip">
        <button
            type="button"
            className="info-tip-btn"
            aria-label={label}
        >
            i
        </button>
        <span className="info-tip-popover" role="tooltip">{text}</span>
    </span>
);

const STATUS = {
    ready: { text: 'Ready', hint: 'Using its fixed address.' },
    reconnect: { text: 'Reconnect it', hint: 'Still using an older address. Turn the device off for a minute, or switch its Wi-Fi off and on. Some devices keep their address until it expires.' },
    offline: { text: 'Not seen right now', hint: 'It has not been on the network recently.' }
};

const emptyForm = {
    mac: '',
    label: '',
    interface: '',
    manual: false,
    enabled: false,
    features: [],
    source_networks: [],
    allowed_source_ips_text: '',
    reserved_ipv6: '',
    custom_rules: [],
    show_advanced: false,
    new_rule: { direction: 'source_to_device', proto: 'tcp', port: '', port_end: '' },
    original_label: '',
    original_enabled: false,
    original_features: [],
    original_source_networks: [],
    original_allowed_source_ips: [],
    original_reserved_ipv6: '',
    original_custom_rules: []
};

const DeviceAccess = () => {
    const [devices, setDevices] = useState([]);
    const [networks, setNetworks] = useState([]);
    const [sourceNetworks, setSourceNetworks] = useState([]);
    const [presets, setPresets] = useState([]);
    const [candidates, setCandidates] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState(null);
    const [busy, setBusy] = useState(false);
    const [modal, setModal] = useState(null); // null | 'add' | 'access'
    const [form, setForm] = useState(emptyForm);
    const [formError, setFormError] = useState(null);
    const [learnDevice, setLearnDevice] = useState(null);
    const [learnData, setLearnData] = useState(null);
    const [learnError, setLearnError] = useState(null);
    const [learnBusy, setLearnBusy] = useState(false);
    const [learnCopied, setLearnCopied] = useState(false);
    const [wakeNotice, setWakeNotice] = useState(null);

    useEffect(() => {
        fetchAll();
    }, []);

    const fetchLearn = async (mac) => {
        try {
            const res = await authFetch(`${API_ENDPOINTS.DEVICE_ACCESS_LEARN}?mac=${encodeURIComponent(mac)}`);
            if (!res.ok) throw new Error(await readError(res, 'Failed to load learn status'));
            const data = await res.json();
            setLearnData(data);
            setLearnError(null);
            return data;
        } catch (err) {
            setLearnError(err.message);
            return null;
        }
    };

    useEffect(() => {
        if (!learnDevice || !learnData || !learnData.active) return undefined;
        const timer = setInterval(async () => {
            const updated = await fetchLearn(learnDevice.mac);
            if (updated && !updated.active) {
                fetchAll();
            }
        }, 2500);
        return () => clearInterval(timer);
    }, [learnDevice, learnData && learnData.active]); // eslint-disable-line react-hooks/exhaustive-deps

    const fetchAll = async () => {
        try {
            setLoading(true);
            const [devRes, candRes] = await Promise.all([
                authFetch(API_ENDPOINTS.DEVICE_ACCESS),
                authFetch(API_ENDPOINTS.DEVICE_ACCESS_CANDIDATES)
            ]);
            if (!devRes.ok) throw new Error(await readError(devRes, 'Failed to load devices'));
            const data = await devRes.json();
            setDevices(data.devices || []);
            setNetworks(data.isolated_networks || []);
            setSourceNetworks(data.source_networks || []);
            setPresets(data.presets || []);
            setCandidates(candRes.ok ? await candRes.json() : []);
            setError(null);
        } catch (err) {
            setError(err.message);
        } finally {
            setLoading(false);
        }
    };

    const closeModal = () => {
        setModal(null);
        setForm(emptyForm);
        setFormError(null);
    };

    const openAdd = () => {
        setForm({ ...emptyForm, manual: candidates.length === 0 });
        setFormError(null);
        setModal('add');
    };

    const openAccess = (device) => {
        const features = Array.isArray(device.features) ? [...device.features] : [];
        const sourceNetworks = Array.isArray(device.source_networks) ? [...device.source_networks] : [];
        const allowedIPs = Array.isArray(device.allowed_source_ips) ? [...device.allowed_source_ips] : [];
        const customRules = Array.isArray(device.custom_rules) ? device.custom_rules.map((r) => ({ ...r })) : [];
        const reservedIPv6 = device.reserved_ipv6 || '';
        const enabled = Boolean(device.enabled);
        setForm({
            ...emptyForm,
            mac: device.mac,
            label: device.label,
            enabled,
            features,
            source_networks: sourceNetworks,
            allowed_source_ips_text: allowedIPs.join(', '),
            reserved_ipv6: reservedIPv6,
            custom_rules: customRules,
            show_advanced: allowedIPs.length > 0 || reservedIPv6 !== '' || customRules.length > 0,
            new_rule: { direction: 'source_to_device', proto: 'tcp', port: '', port_end: '' },
            original_label: device.label,
            original_enabled: enabled,
            original_features: [...features],
            original_source_networks: [...sourceNetworks],
            original_allowed_source_ips: [...allowedIPs],
            original_reserved_ipv6: reservedIPv6,
            original_custom_rules: customRules.map((r) => ({ ...r }))
        });
        setFormError(null);
        setModal('access');
    };

    const openLearn = async (device) => {
        setModal(null);
        setLearnDevice(device);
        setLearnData(null);
        setLearnError(null);
        setLearnCopied(false);
        await fetchLearn(device.mac);
    };

    const closeLearn = () => {
        setLearnDevice(null);
        setLearnData(null);
        setLearnError(null);
        setLearnCopied(false);
    };

    const startLearn = async () => {
        if (!learnDevice) return;
        try {
            setLearnBusy(true);
            const res = await authFetch(`${API_ENDPOINTS.DEVICE_ACCESS_LEARN}?mac=${encodeURIComponent(learnDevice.mac)}`, {
                method: 'POST'
            });
            if (!res.ok) throw new Error(await readError(res, 'Could not start learn mode'));
            const data = await res.json();
            setLearnData(data);
            setLearnError(null);
            fetchAll();
        } catch (err) {
            setLearnError(err.message);
        } finally {
            setLearnBusy(false);
        }
    };

    const stopLearn = async () => {
        if (!learnDevice) return;
        try {
            setLearnBusy(true);
            const res = await authFetch(`${API_ENDPOINTS.DEVICE_ACCESS_LEARN}?mac=${encodeURIComponent(learnDevice.mac)}`, {
                method: 'DELETE'
            });
            if (!res.ok) throw new Error(await readError(res, 'Could not stop learn mode'));
            const data = await res.json();
            setLearnData(data);
            setLearnError(null);
            fetchAll();
        } catch (err) {
            setLearnError(err.message);
        } finally {
            setLearnBusy(false);
        }
    };

    const copyLearnSummary = () => {
        if (!learnDevice || !learnData) return;
        const lines = [
            `Device: ${learnDevice.label} (${learnDevice.reserved_ip} on ${learnDevice.interface})`,
            `Source networks: ${(learnData.source_networks || learnDevice.source_networks || []).join(', ') || 'none'}`,
            'Blocked flows:'
        ];
        const flows = learnData.flows || [];
        if (flows.length === 0) {
            lines.push('  (none observed)');
        } else {
            flows.forEach((f) => {
                const dir = f.direction === 'device_to_source' ? 'Device -> LAN' : 'LAN -> Device';
                lines.push(`  ${dir} | ${f.proto} | ${f.src_ip}:${f.src_port} -> ${f.dst_ip}:${f.dst_port} | packets=${f.packets}`);
            });
        }
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(lines.join('\n')).then(() => {
                setLearnCopied(true);
                setTimeout(() => setLearnCopied(false), 2000);
            }).catch(() => {});
        }
    };

    const formatCountdown = (secs) => {
        const s = Math.max(0, Number(secs) || 0);
        const m = Math.floor(s / 60);
        const rem = s % 60;
        return `${m}:${rem < 10 ? '0' : ''}${rem}`;
    };

    const togglePresetFeature = (presetId, checked) => {
        let nextFeatures;
        if (presetId === 'roku') {
            const other = form.features.filter((f) => f !== 'roku' && f !== 'roku_private_listening');
            nextFeatures = checked ? Array.from(new Set([...other, 'roku', 'roku_private_listening'])) : other;
        } else {
            nextFeatures = checked
                ? Array.from(new Set([...form.features, presetId]))
                : form.features.filter((f) => f !== presetId);
        }
        setForm({
            ...form,
            enabled: nextFeatures.length > 0 || form.custom_rules.length > 0,
            features: nextFeatures
        });
    };

    const addCustomRule = () => {
        const p1 = Number(form.new_rule.port);
        const p2 = form.new_rule.port_end ? Number(form.new_rule.port_end) : 0;
        if (!Number.isInteger(p1) || p1 < 1 || p1 > 65535) {
            setFormError('Custom port must be between 1 and 65535.');
            return;
        }
        if (p2 !== 0 && (!Number.isInteger(p2) || p2 < p1 || p2 > 65535 || p2 - p1 > 1000)) {
            setFormError('Custom end port must be >= start port with span <= 1000.');
            return;
        }
        if (form.custom_rules.length >= 8) {
            setFormError('Maximum 8 custom port rules per device.');
            return;
        }
        const nextRule = {
            direction: form.new_rule.direction,
            proto: form.new_rule.proto,
            port: p1,
            ...(p2 > p1 ? { port_end: p2 } : {})
        };
        const dup = form.custom_rules.some((r) =>
            r.direction === nextRule.direction &&
            r.proto === nextRule.proto &&
            r.port === nextRule.port &&
            (r.port_end || 0) === (nextRule.port_end || 0)
        );
        if (dup) return;
        setFormError(null);
        setForm({
            ...form,
            enabled: true,
            custom_rules: [...form.custom_rules, nextRule],
            new_rule: { ...form.new_rule, port: '', port_end: '' }
        });
    };

    const removeCustomRule = (idx) => {
        const nextRules = form.custom_rules.filter((_, i) => i !== idx);
        setForm({
            ...form,
            enabled: form.features.length > 0 || nextRules.length > 0,
            custom_rules: nextRules
        });
    };

    const isLearnFlowAllowed = (f) => {
        if (!learnDevice) return false;
        const proto = (f.proto || '').toLowerCase();
        return (learnDevice.custom_rules || []).some((r) =>
            r.direction === f.direction && r.proto === proto && r.port === f.dst_port && !r.port_end
        );
    };

    const promoteLearnFlow = async (f) => {
        if (!learnDevice || !f.dst_port) return;
        const proto = (f.proto || '').toLowerCase();
        if (proto !== 'tcp' && proto !== 'udp') return;
        const existing = Array.isArray(learnDevice.custom_rules) ? learnDevice.custom_rules : [];
        if (isLearnFlowAllowed(f)) return;
        const nextRules = [...existing, { direction: f.direction, proto, port: f.dst_port }];
        try {
            setLearnBusy(true);
            setLearnError(null);
            const res = await authFetch(`${API_ENDPOINTS.DEVICE_ACCESS_RULES}?mac=${encodeURIComponent(learnDevice.mac)}`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    enabled: true,
                    features: learnDevice.features || [],
                    source_networks: learnDevice.source_networks || [],
                    allowed_source_ips: learnDevice.allowed_source_ips || [],
                    reserved_ipv6: learnDevice.reserved_ipv6 || '',
                    custom_rules: nextRules
                })
            });
            if (!res.ok) throw new Error(await readError(res, 'Could not add custom port rule'));
            const updated = await res.json();
            setLearnDevice({ ...learnDevice, ...updated });
            fetchAll();
        } catch (err) {
            setLearnError(err.message);
        } finally {
            setLearnBusy(false);
        }
    };

    const rowPresets = (d) => {
        if (!d.enabled || !(d.source_networks || []).length) return [];
        const feats = new Set((d.features || []).map((f) => (f === 'roku_private_listening' ? 'roku' : f)));
        return presets.filter((p) => feats.has(p.id));
    };

    const wakeDevice = async (device) => {
        try {
            setBusy(true);
            setError(null);
            setWakeNotice(null);
            const res = await authFetch(`${API_ENDPOINTS.DEVICE_ACCESS_WAKE}?mac=${encodeURIComponent(device.mac)}`, {
                method: 'POST'
            });
            if (!res.ok) throw new Error(await readError(res, 'Failed to send Wake-on-LAN packet'));
            setWakeNotice(`Sent Wake-on-LAN packet to ${device.label} on ${device.interface}.`);
            setTimeout(() => setWakeNotice(null), 5000);
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };

    const toggleSourceNetwork = (iface) => {
        const has = form.source_networks.includes(iface);
        const next = has
            ? form.source_networks.filter((x) => x !== iface)
            : [...form.source_networks, iface];
        setForm({ ...form, source_networks: next });
    };

    const pickCandidate = (mac) => {
        const c = candidates.find((x) => x.mac === mac);
        setForm({
            ...form,
            mac,
            interface: c ? c.interface : '',
            label: form.label || (c ? c.name || c.hostname || '' : '')
        });
    };

    const sameStringSet = (a, b) => {
        const sa = [...(a || [])].sort();
        const sb = [...(b || [])].sort();
        return sa.length === sb.length && sa.every((v, i) => v === sb[i]);
    };

    const submit = async (e) => {
        e.preventDefault();
        try {
            setBusy(true);
            if (modal === 'access') {
                if (form.label.trim() !== (form.original_label || '').trim()) {
                    const renameRes = await authFetch(`${API_ENDPOINTS.DEVICE_ACCESS}?mac=${encodeURIComponent(form.mac)}`, {
                        method: 'PUT',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ label: form.label })
                    });
                    if (!renameRes.ok) throw new Error(await readError(renameRes, 'Failed to rename device'));
                }
                const parsedSourceIPs = (form.allowed_source_ips_text || '')
                    .split(',')
                    .map((s) => s.trim())
                    .filter(Boolean);
                const reservedV6 = (form.reserved_ipv6 || '').trim();
                const rulesChanged = form.enabled !== form.original_enabled ||
                    !sameStringSet(form.features, form.original_features) ||
                    !sameStringSet(form.source_networks, form.original_source_networks) ||
                    !sameStringSet(parsedSourceIPs, form.original_allowed_source_ips) ||
                    reservedV6 !== (form.original_reserved_ipv6 || '') ||
                    JSON.stringify(form.custom_rules) !== JSON.stringify(form.original_custom_rules);
                if (rulesChanged) {
                    const rulesRes = await authFetch(`${API_ENDPOINTS.DEVICE_ACCESS_RULES}?mac=${encodeURIComponent(form.mac)}`, {
                        method: 'PUT',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            enabled: form.enabled,
                            features: form.features,
                            source_networks: form.source_networks,
                            allowed_source_ips: parsedSourceIPs,
                            reserved_ipv6: reservedV6,
                            custom_rules: form.custom_rules
                        })
                    });
                    if (!rulesRes.ok) throw new Error(await readError(rulesRes, 'The change was not applied'));
                }
            } else {
                const body = { mac: form.mac, label: form.label };
                // The network is only sent when the device was typed in, or has not been seen.
                if (form.manual || !candidates.find((c) => c.mac === form.mac)) body.interface = form.interface;
                const response = await authFetch(API_ENDPOINTS.DEVICE_ACCESS, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(body)
                });
                if (!response.ok) throw new Error(await readError(response, 'The change was not applied'));
            }
            closeModal();
            fetchAll();
        } catch (err) {
            setFormError(err.message);
        } finally {
            setBusy(false);
        }
    };

    const remove = async (device) => {
        const note = device.reservation_managed
            ? 'Its fixed address reservation will be released.'
            : 'Your own DHCP reservation for it will be kept.';
        if (!window.confirm(`Remove "${device.label}"? ${note}`)) return;
        try {
            setBusy(true);
            const response = await authFetch(`${API_ENDPOINTS.DEVICE_ACCESS}?mac=${encodeURIComponent(device.mac)}`, { method: 'DELETE' });
            if (!response.ok) throw new Error(await readError(response, 'The change was not applied'));
            await fetchAll();
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };

    const noNetworks = !loading && networks.length === 0;
    const selectedCandidate = candidates.find((c) => c.mac === form.mac);
    const showRandomizedWarning = modal === 'add' && (
        (selectedCandidate && selectedCandidate.randomized_mac) ||
        (form.manual && isLocallyAdministeredMAC(form.mac))
    );

    return (
        <div className="port-forwarding-page guest-access-page">
            <div className="page-header">
                <div>
                    <h1>Device Access</h1>
                    <p className="subtitle">
                        Register devices on your Guest / IoT networks and choose which LAN networks may discover and
                        control them (starting with Roku remote control). Everything stays isolated unless enabled.
                    </p>
                </div>
                <button type="button" className="btn btn-primary" onClick={openAdd} disabled={busy || noNetworks}>
                    <Plus size={18} />
                    Add Device
                </button>
            </div>

            {error && <div className="alert alert-danger">{error}</div>}
            {wakeNotice && <div className="guest-hint" style={{ marginBottom: '0.75rem' }}>{wakeNotice}</div>}

            {noNetworks && (
                <div className="guest-status warn">
                    <ShieldAlert size={20} />
                    <div>
                        <strong>No isolated network yet.</strong>
                        <p>
                            Set the label of an interface (for example the VLAN for your TVs) to Guest or IoT on the
                            Interfaces page, then come back here.
                        </p>
                    </div>
                </div>
            )}

            <div className="rules-list">
                {loading ? (
                    <div className="loading-state">Loading devices...</div>
                ) : devices.length === 0 ? (
                    !noNetworks && (
                        <div className="empty-state">
                            <p>No devices registered yet.</p>
                            <p className="guest-hint">Choose Add Device and pick one of the devices seen on your isolated networks.</p>
                        </div>
                    )
                ) : (
                    <div className="table-container">
                        <table className="data-table">
                            <thead>
                                <tr>
                                    <th>Device</th>
                                    <th>Network</th>
                                    <th>Access</th>
                                    <th>Status</th>
                                    <th>Actions</th>
                                </tr>
                            </thead>
                            <tbody>
                                {devices.map((d) => {
                                    const status = STATUS[d.state] || STATUS.offline;
                                    const activeList = rowPresets(d);
                                    const customCount = d.enabled && (d.source_networks || []).length > 0 ? (d.custom_rules || []).length : 0;
                                    const activeAccess = activeList.length > 0 || customCount > 0;
                                    return (
                                        <tr key={d.mac}>
                                            <td>
                                                <strong>{d.label}</strong>
                                                {d.vendor && <span className="guest-hint">{d.vendor}</span>}
                                                {d.randomized_mac && (
                                                    <span className="guest-hint">
                                                        Note: Uses a randomized MAC address — disable Private Wi-Fi Address on this device so its fixed address stays attached.
                                                    </span>
                                                )}
                                                <details>
                                                    <summary className="guest-hint">Details</summary>
                                                    <div className="guest-hint">MAC address: {d.mac}</div>
                                                    <div className="guest-hint">Fixed address: {d.reserved_ip}</div>
                                                    {d.current_ip && d.current_ip !== d.reserved_ip && (
                                                        <div className="guest-hint">Using now: {d.current_ip}</div>
                                                    )}
                                                    <div className="guest-hint">
                                                        {d.reservation_managed ? 'Reservation created automatically.' : 'Uses a reservation you made yourself.'}
                                                    </div>
                                                </details>
                                            </td>
                                            <td><span className="guest-chip">{d.interface}</span></td>
                                            <td>
                                                {activeAccess ? (
                                                    <>
                                                        <div>
                                                            {activeList.map((p) => p.short_name || p.name).join(' + ')}
                                                            {customCount > 0 && `${activeList.length > 0 ? ' + ' : ''}${customCount} custom`}
                                                            {activeList.some((p) => !p.verified) && (
                                                                <> <span className="guest-chip">Unverified</span></>
                                                            )}
                                                            {(d.allowed_source_ips || []).length > 0 && (
                                                                <> <span className="guest-chip">IP filtered</span></>
                                                            )}
                                                            {d.learning && <> <span className="guest-chip">Learning</span></>}
                                                        </div>
                                                        <div className="guest-hint">
                                                            From:{' '}
                                                            {(d.source_networks || []).map((n) => (
                                                                <span key={n} className="guest-chip">{n}</span>
                                                            ))}
                                                        </div>
                                                    </>
                                                ) : (
                                                    <span className="guest-hint">Off (isolated)</span>
                                                )}
                                            </td>
                                            <td>
                                                {status.text}
                                                <span className="guest-hint">{status.hint}</span>
                                            </td>
                                            <td>
                                                <div className="device-actions-grid">
                                                    <button className="btn-icon" onClick={() => wakeDevice(d)} disabled={busy} title="Wake device (Wake-on-LAN)">
                                                        <Power size={16} />
                                                    </button>
                                                    <button className="btn-icon" onClick={() => openAccess(d)} disabled={busy} title="Configure device">
                                                        <Sliders size={16} />
                                                    </button>
                                                    <button className="btn-icon" onClick={() => openLearn(d)} disabled={busy} title="Learn blocked flows">
                                                        <Activity size={16} />
                                                    </button>
                                                    <button className="btn-icon danger" onClick={() => remove(d)} disabled={busy} title="Remove device">
                                                        <Trash2 size={16} />
                                                    </button>
                                                </div>
                                            </td>
                                        </tr>
                                    );
                                })}
                            </tbody>
                        </table>
                    </div>
                )}
            </div>

            {modal && (
                <div className="modal-overlay">
                    <div className="modal-content">
                        <div className="modal-header">
                            <h2>{modal === 'access' ? `Configure ${form.original_label || form.label || 'device'}` : 'Add device'}</h2>
                            <button type="button" className="modal-close" onClick={closeModal} aria-label="Close">
                                <X size={20} />
                            </button>
                        </div>
                        <form className="modal-form" onSubmit={submit}>
                            <div className="modal-body">
                            {modal === 'access' && (
                                <div className="form-group">
                                    <div className="info-tip-label">
                                        <label>Label</label>
                                        <InfoTip text="The name you will see everywhere in the dashboard." label="Label info" />
                                    </div>
                                    <input
                                        className="form-input"
                                        type="text"
                                        required
                                        maxLength={64}
                                        placeholder="e.g. Living room TV"
                                        value={form.label}
                                        onChange={(e) => setForm({ ...form, label: e.target.value })}
                                    />
                                </div>
                            )}

                            {modal === 'access' && (
                                <>
                                    <div className="form-group">
                                        <label>Features</label>
                                        {presets.map((p) => (
                                            <div key={p.id} className="info-tip-row" style={{ marginBottom: '0.5rem' }}>
                                                <label className="guest-check" style={{ marginBottom: 0 }}>
                                                    <input
                                                        type="checkbox"
                                                        checked={form.enabled && form.features.includes(p.id)}
                                                        onChange={(e) => togglePresetFeature(p.id, e.target.checked)}
                                                    />
                                                    {p.name}
                                                    {!p.verified && <span className="guest-chip">Unverified</span>}
                                                </label>
                                                <InfoTip text={p.description} label={`${p.name} details`} />
                                            </div>
                                        ))}
                                    </div>
                                    <div className="form-group">
                                        <div className="info-tip-label">
                                            <label>Allow from networks</label>
                                            <InfoTip
                                                text="None are selected by default. Only ticked networks can see or reach this device."
                                                label="Allow from networks info"
                                            />
                                        </div>
                                        {sourceNetworks.length === 0 ? (
                                            <span className="guest-hint">No eligible LAN networks found.</span>
                                        ) : (
                                            <div className="guest-checks">
                                                {sourceNetworks.map((n) => (
                                                    <label key={n.interface} className="guest-check">
                                                        <input
                                                            type="checkbox"
                                                            checked={form.source_networks.includes(n.interface)}
                                                            onChange={() => toggleSourceNetwork(n.interface)}
                                                        />
                                                        {n.interface} ({n.network})
                                                    </label>
                                                ))}
                                            </div>
                                        )}
                                    </div>
                                    <div className="form-group">
                                        <button
                                            type="button"
                                            className="btn btn-secondary btn-block"
                                            style={{ justifyContent: 'space-between' }}
                                            onClick={() => setForm({ ...form, show_advanced: !form.show_advanced })}
                                        >
                                            <span>Advanced (Custom ports & Controller filter)</span>
                                            <span>{form.show_advanced ? 'Hide' : 'Show'}</span>
                                        </button>
                                        {form.show_advanced && (
                                            <div style={{ marginTop: '0.85rem', paddingLeft: '0.6rem', borderLeft: '2px solid var(--border-color)' }}>
                                                <div className="form-group">
                                                    <div className="info-tip-label">
                                                        <label>Restrict to Controller / Source IPs (optional)</label>
                                                        <InfoTip
                                                            text="Leave blank to allow all hosts on selected networks, or enter comma-separated IPv4 addresses (e.g. your Home Assistant IP)."
                                                            label="Controller IP filter info"
                                                        />
                                                    </div>
                                                    <input
                                                        className="form-input"
                                                        type="text"
                                                        placeholder="e.g. 192.168.1.50"
                                                        value={form.allowed_source_ips_text}
                                                        onChange={(e) => setForm({ ...form, allowed_source_ips_text: e.target.value })}
                                                    />
                                                </div>
                                                <div className="form-group">
                                                    <div className="info-tip-label">
                                                        <label>IPv6 Address (optional, Matter)</label>
                                                        <InfoTip
                                                            text="Optional fixed unicast IPv6 address for Matter mDNS and port 5540 rules when IPv6 prefixes exist on both LAN and IoT."
                                                            label="IPv6 address info"
                                                        />
                                                    </div>
                                                    <input
                                                        className="form-input"
                                                        type="text"
                                                        placeholder="e.g. fd00:20::24"
                                                        value={form.reserved_ipv6}
                                                        onChange={(e) => setForm({ ...form, reserved_ipv6: e.target.value })}
                                                    />
                                                </div>
                                                <div className="form-group" style={{ marginBottom: 0 }}>
                                                    <div className="info-tip-label">
                                                        <label>Custom Port Rules ({form.custom_rules.length}/8)</label>
                                                        <InfoTip
                                                            text="Narrow exceptions (single port or range up to 1000 ports) logged to the audit log."
                                                            label="Custom ports info"
                                                        />
                                                    </div>
                                                    {form.custom_rules.map((cr, idx) => (
                                                        <div key={`${cr.direction}-${cr.proto}-${cr.port}-${idx}`} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '0.35rem' }}>
                                                            <span className="guest-hint" style={{ margin: 0 }}>
                                                                {cr.direction === 'device_to_source' ? 'Device -> LAN' : 'LAN -> Device'} | {cr.proto.toUpperCase()} {cr.port}{cr.port_end > cr.port ? `-${cr.port_end}` : ''}
                                                            </span>
                                                            <button type="button" className="btn-icon danger" onClick={() => removeCustomRule(idx)} title="Remove custom rule">
                                                                <Trash2 size={14} />
                                                            </button>
                                                        </div>
                                                    ))}
                                                    <div style={{ display: 'grid', gridTemplateColumns: '1.3fr 0.8fr 0.8fr 0.8fr auto', gap: '0.35rem', alignItems: 'center', marginTop: '0.4rem' }}>
                                                        <select
                                                            className="form-select"
                                                            value={form.new_rule.direction}
                                                            onChange={(e) => setForm({ ...form, new_rule: { ...form.new_rule, direction: e.target.value } })}
                                                        >
                                                            <option value="source_to_device">LAN -&gt; Dev</option>
                                                            <option value="device_to_source">Dev -&gt; LAN</option>
                                                        </select>
                                                        <select
                                                            className="form-select"
                                                            value={form.new_rule.proto}
                                                            onChange={(e) => setForm({ ...form, new_rule: { ...form.new_rule, proto: e.target.value } })}
                                                        >
                                                            <option value="tcp">TCP</option>
                                                            <option value="udp">UDP</option>
                                                        </select>
                                                        <input
                                                            className="form-input"
                                                            type="number"
                                                            min={1}
                                                            max={65535}
                                                            placeholder="Port"
                                                            value={form.new_rule.port}
                                                            onChange={(e) => setForm({ ...form, new_rule: { ...form.new_rule, port: e.target.value } })}
                                                        />
                                                        <input
                                                            className="form-input"
                                                            type="number"
                                                            min={1}
                                                            max={65535}
                                                            placeholder="End"
                                                            value={form.new_rule.port_end}
                                                            onChange={(e) => setForm({ ...form, new_rule: { ...form.new_rule, port_end: e.target.value } })}
                                                        />
                                                        <button type="button" className="btn btn-sm btn-secondary" onClick={addCustomRule}>
                                                            Add
                                                        </button>
                                                    </div>
                                                </div>
                                            </div>
                                        )}
                                    </div>
                                </>
                            )}

                            {modal === 'add' && !form.manual && (
                                <div className="form-group">
                                    <label>Device</label>
                                    <select className="form-select" required value={form.mac} onChange={(e) => pickCandidate(e.target.value)}>
                                        <option value="">Choose a device seen on an isolated network...</option>
                                        {candidates.map((c) => (
                                            <option key={c.mac} value={c.mac}>
                                                {(c.name || c.hostname || c.vendor || 'Unknown device')} - {c.mac} - {c.interface}{c.active ? '' : ' (not active)'}
                                            </option>
                                        ))}
                                    </select>
                                    <span className="guest-hint">
                                        Not listed?{' '}
                                        <a href="#manual" onClick={(e) => { e.preventDefault(); setForm({ ...form, manual: true, mac: '', interface: networks[0] ? networks[0].interface : '' }); }}>
                                            Enter its MAC address instead.
                                        </a>
                                    </span>
                                </div>
                            )}

                            {modal === 'add' && form.manual && (
                                <>
                                    <div className="form-group">
                                        <label>MAC address</label>
                                        <input
                                            className="form-input"
                                            type="text"
                                            required
                                            placeholder="aa:bb:cc:dd:ee:ff"
                                            value={form.mac}
                                            onChange={(e) => setForm({ ...form, mac: e.target.value })}
                                        />
                                    </div>
                                    <div className="form-group">
                                        <label>Network</label>
                                        <select className="form-select" required value={form.interface} onChange={(e) => setForm({ ...form, interface: e.target.value })}>
                                            {networks.map((n) => (
                                                <option key={n.interface} value={n.interface}>{n.interface} ({n.network})</option>
                                            ))}
                                        </select>
                                    </div>
                                </>
                            )}

                            {modal !== 'access' && (
                                <div className="form-group">
                                    <label>Label</label>
                                    <input
                                        className="form-input"
                                        type="text"
                                        required
                                        maxLength={64}
                                        placeholder="e.g. Living room TV"
                                        value={form.label}
                                        onChange={(e) => setForm({ ...form, label: e.target.value })}
                                    />
                                    <span className="guest-hint">The name you will see everywhere in the dashboard.</span>
                                </div>
                            )}

                            {showRandomizedWarning && (
                                <div className="guest-hint">
                                    Note: This looks like a randomized MAC address. Disable Private Wi-Fi Address for this network on the device so its fixed address does not change.
                                </div>
                            )}

                            {formError && <div className="alert alert-danger" role="alert">{formError}</div>}
                            </div>

                            <div className="modal-footer">
                                <button type="button" className="btn btn-secondary" onClick={closeModal}>
                                    <X size={18} />
                                    Cancel
                                </button>
                                <button type="submit" className="btn btn-primary" disabled={busy}>
                                    <Save size={18} />
                                    {busy ? 'Saving...' : modal === 'access' ? 'Save' : 'Add'}
                                </button>
                            </div>
                        </form>
                    </div>
                </div>
            )}

            {learnDevice && (
                <div className="modal-overlay">
                    <div className="modal-content modal-lg">
                        <div className="modal-header">
                            <h2>Learn blocked flows: {learnDevice.label}</h2>
                            <button type="button" className="modal-close" onClick={closeLearn} aria-label="Close">
                                <X size={20} />
                            </button>
                        </div>
                        <div className="modal-body">
                            <p className="guest-hint">
                                Logs blocked traffic for 5 minutes between {learnDevice.reserved_ip} ({learnDevice.interface}) and your selected LAN networks without opening extra ports. Use Private Listening in your Roku app while active to measure the exact ports needed.
                            </p>

                            {(!learnDevice.enabled || !(learnDevice.source_networks || []).length) && (
                                <div className="alert alert-danger" role="alert">
                                    Configure access and select at least one LAN network first.
                                </div>
                            )}

                            {learnError && <div className="alert alert-danger" role="alert">{learnError}</div>}
                            {learnData && learnData.log_warning && (
                                <div className="alert alert-danger" role="alert">{learnData.log_warning}</div>
                            )}

                            <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center', marginBottom: '0.5rem', flexWrap: 'wrap' }}>
                                {learnData && learnData.active ? (
                                    <>
                                        <button type="button" className="btn btn-secondary" onClick={stopLearn} disabled={learnBusy}>
                                            <Power size={16} />
                                            {learnBusy ? 'Stopping...' : `Stop (${formatCountdown(learnData.remaining_seconds)} left)`}
                                        </button>
                                        <span className="guest-chip">Active: {(learnData.source_networks || []).join(', ')}</span>
                                    </>
                                ) : (
                                    <button
                                        type="button"
                                        className="btn btn-primary"
                                        onClick={startLearn}
                                        disabled={learnBusy || !learnDevice.enabled || !(learnDevice.source_networks || []).length}
                                    >
                                        <Play size={16} />
                                        {learnBusy ? 'Starting...' : 'Start Learning (5 min)'}
                                    </button>
                                )}
                                {learnData && (learnData.flows || []).length > 0 && (
                                    <button type="button" className="btn btn-secondary" onClick={copyLearnSummary}>
                                        <FileText size={16} />
                                        {learnCopied ? 'Copied!' : 'Copy summary'}
                                    </button>
                                )}
                            </div>

                            {learnData && (
                                (learnData.flows || []).length === 0 ? (
                                    <div className="guest-hint">
                                        {learnData.active
                                            ? 'Listening for blocked flows... Trigger the feature (for example Private Listening) on your phone now.'
                                            : 'No blocked cross-network flows captured yet.'}
                                    </div>
                                ) : (
                                    <div className="table-container">
                                        <table className="data-table">
                                            <thead>
                                                <tr>
                                                    <th>Direction</th>
                                                    <th>Proto</th>
                                                    <th>Dest Port</th>
                                                    <th>Flow Sample</th>
                                                    <th>Packets</th>
                                                    <th>Action</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {learnData.flows.map((f, idx) => {
                                                    const canPromote = f.dst_port > 0 && (f.proto === 'TCP' || f.proto === 'UDP');
                                                    const allowed = isLearnFlowAllowed(f);
                                                    return (
                                                        <tr key={`${f.direction}-${f.proto}-${f.dst_port}-${idx}`}>
                                                            <td>{f.direction === 'device_to_source' ? 'Device -> LAN' : 'LAN -> Device'}</td>
                                                            <td><span className="guest-chip">{f.proto}</span></td>
                                                            <td>{f.dst_port || '-'}</td>
                                                            <td className="guest-hint">{f.src_ip}:{f.src_port} {'->'} {f.dst_ip}:{f.dst_port}</td>
                                                            <td>{f.packets}</td>
                                                            <td>
                                                                {canPromote && (
                                                                    allowed ? (
                                                                        <span className="guest-chip">Allowed</span>
                                                                    ) : (
                                                                        <button
                                                                            type="button"
                                                                            className="btn btn-sm btn-secondary"
                                                                            disabled={learnBusy}
                                                                            onClick={() => promoteLearnFlow(f)}
                                                                        >
                                                                            Allow
                                                                        </button>
                                                                    )
                                                                )}
                                                            </td>
                                                        </tr>
                                                    );
                                                })}
                                            </tbody>
                                        </table>
                                    </div>
                                )
                            )}
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
};

export default DeviceAccess;
