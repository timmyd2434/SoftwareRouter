import React, { useState, useEffect } from 'react';
import { Trash2, Plus, Save, X, Edit2, ShieldAlert, Sliders } from 'lucide-react';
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
    source_networks: []
};

const DeviceAccess = () => {
    const [devices, setDevices] = useState([]);
    const [networks, setNetworks] = useState([]);
    const [sourceNetworks, setSourceNetworks] = useState([]);
    const [candidates, setCandidates] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState(null);
    const [busy, setBusy] = useState(false);
    const [modal, setModal] = useState(null); // null | 'add' | 'rename' | 'access'
    const [form, setForm] = useState(emptyForm);
    const [formError, setFormError] = useState(null);

    useEffect(() => {
        fetchAll();
    }, []);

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

    const openRename = (device) => {
        setForm({ ...emptyForm, mac: device.mac, label: device.label });
        setFormError(null);
        setModal('rename');
    };

    const openAccess = (device) => {
        setForm({
            ...emptyForm,
            mac: device.mac,
            label: device.label,
            enabled: Boolean(device.enabled),
            features: Array.isArray(device.features) ? [...device.features] : [],
            source_networks: Array.isArray(device.source_networks) ? [...device.source_networks] : []
        });
        setFormError(null);
        setModal('access');
    };

    const toggleRokuFeature = (checked) => {
        const nextFeatures = checked
            ? Array.from(new Set([...form.features, 'roku']))
            : form.features.filter((f) => f !== 'roku');
        setForm({
            ...form,
            enabled: checked && nextFeatures.length > 0,
            features: nextFeatures
        });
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

    const submit = async (e) => {
        e.preventDefault();
        try {
            setBusy(true);
            let response;
            if (modal === 'rename') {
                response = await authFetch(`${API_ENDPOINTS.DEVICE_ACCESS}?mac=${encodeURIComponent(form.mac)}`, {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ label: form.label })
                });
            } else if (modal === 'access') {
                response = await authFetch(`${API_ENDPOINTS.DEVICE_ACCESS_RULES}?mac=${encodeURIComponent(form.mac)}`, {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        enabled: form.enabled,
                        features: form.features,
                        source_networks: form.source_networks
                    })
                });
            } else {
                const body = { mac: form.mac, label: form.label };
                // The network is only sent when the device was typed in, or has not been seen.
                if (form.manual || !candidates.find((c) => c.mac === form.mac)) body.interface = form.interface;
                response = await authFetch(API_ENDPOINTS.DEVICE_ACCESS, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(body)
                });
            }
            if (!response.ok) throw new Error(await readError(response, 'The change was not applied'));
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
                <button className="btn-primary" onClick={openAdd} disabled={busy || noNetworks}>
                    <Plus size={18} />
                    Add Device
                </button>
            </div>

            {error && <div className="guest-error">{error}</div>}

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
                    <div className="loading">Loading devices...</div>
                ) : devices.length === 0 ? (
                    !noNetworks && (
                        <div className="empty-state">
                            <p>No devices registered yet.</p>
                            <p className="guest-hint">Choose Add Device and pick one of the devices seen on your isolated networks.</p>
                        </div>
                    )
                ) : (
                    <div className="table-container">
                        <table>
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
                                    const activeRoku = d.enabled && (d.features || []).includes('roku') && (d.source_networks || []).length > 0;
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
                                                {activeRoku ? (
                                                    <>
                                                        <div>Roku remote</div>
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
                                                <button className="btn-icon" onClick={() => openAccess(d)} disabled={busy} title="Configure access">
                                                    <Sliders size={16} />
                                                </button>
                                                <button className="btn-icon" onClick={() => openRename(d)} disabled={busy} title="Rename device">
                                                    <Edit2 size={16} />
                                                </button>
                                                <button className="btn-icon danger" onClick={() => remove(d)} disabled={busy} title="Remove device">
                                                    <Trash2 size={16} />
                                                </button>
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
                    <div className="modal">
                        <div className="modal-header">
                            <h2>{modal === 'rename' ? 'Rename device' : modal === 'access' ? `Access for ${form.label}` : 'Add device'}</h2>
                            <button className="btn-icon" onClick={closeModal} aria-label="Close">
                                <X size={20} />
                            </button>
                        </div>
                        <form onSubmit={submit}>
                            {modal === 'access' && (
                                <>
                                    <div className="form-group">
                                        <label>Features</label>
                                        <label className="guest-check">
                                            <input
                                                type="checkbox"
                                                checked={form.enabled && form.features.includes('roku')}
                                                onChange={(e) => toggleRokuFeature(e.target.checked)}
                                            />
                                            Roku remote control (discovery + port 8060)
                                        </label>
                                        <span className="guest-hint">
                                            Allows Roku apps on selected LAN networks to discover and control this TV. Audio/private listening is not included yet.
                                        </span>
                                    </div>
                                    <div className="form-group">
                                        <label>Allow from networks</label>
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
                                        <span className="guest-hint">
                                            None are selected by default. Only ticked networks can see or reach this device.
                                        </span>
                                    </div>
                                </>
                            )}

                            {modal === 'add' && !form.manual && (
                                <div className="form-group">
                                    <label>Device</label>
                                    <select required value={form.mac} onChange={(e) => pickCandidate(e.target.value)}>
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
                                            type="text"
                                            required
                                            placeholder="aa:bb:cc:dd:ee:ff"
                                            value={form.mac}
                                            onChange={(e) => setForm({ ...form, mac: e.target.value })}
                                        />
                                    </div>
                                    <div className="form-group">
                                        <label>Network</label>
                                        <select required value={form.interface} onChange={(e) => setForm({ ...form, interface: e.target.value })}>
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

                            {formError && <div className="guest-error" role="alert">{formError}</div>}

                            <div className="modal-actions">
                                <button type="button" className="btn-secondary" onClick={closeModal}>
                                    <X size={18} />
                                    Cancel
                                </button>
                                <button type="submit" className="btn-primary" disabled={busy}>
                                    <Save size={18} />
                                    {busy ? 'Saving...' : modal === 'rename' || modal === 'access' ? 'Save' : 'Add'}
                                </button>
                            </div>
                        </form>
                    </div>
                </div>
            )}
        </div>
    );
};

export default DeviceAccess;
