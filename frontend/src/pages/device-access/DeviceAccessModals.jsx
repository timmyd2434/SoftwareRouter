import React from 'react';
import { X, Save, Trash2, Plus, Power, Play } from 'lucide-react';
import Modal from '../../components/Modal';
import InfoTip from './InfoTip';

const DeviceAccessModals = ({
    modal, closeModal, submit, form, setForm, busy, formError,
    candidates, presets, sourceNetworks, networks, showRandomizedWarning,
    pickCandidate, togglePresetFeature, toggleSourceNetwork, removeCustomRule, addCustomRule,
    learnDevice, closeLearn, learnError, learnData, learnBusy, learnCopied,
    stopLearn, startLearn, copyLearnSummary, formatCountdown, isLearnFlowAllowed,
    promoteLearnFlow,
}) => (
    <>
            <Modal
                isOpen={Boolean(modal)}
                onClose={closeModal}
                title={modal === 'access' ? `Configure ${form.original_label || form.label || 'device'}` : 'Add device'}
                closedBy="closerequest"
            >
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
                                            <div key={p.id} className="info-tip-row da-preset-row">
                                                <label className="guest-check mb-0">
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
                                            className="btn btn-secondary btn-block da-advanced-toggle"
                                            onClick={() => setForm({ ...form, show_advanced: !form.show_advanced })}
                                        >
                                            <span>Advanced (Custom ports & Controller filter)</span>
                                            <span>{form.show_advanced ? 'Hide' : 'Show'}</span>
                                        </button>
                                        {form.show_advanced && (
                                            <div className="da-advanced-panel">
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
                                                <div className="form-group mb-0">
                                                    <div className="info-tip-label">
                                                        <label>Custom Port Rules ({form.custom_rules.length}/8)</label>
                                                        <InfoTip
                                                            text="Narrow exceptions (single port or range up to 1000 ports) logged to the audit log."
                                                            label="Custom ports info"
                                                        />
                                                    </div>
                                                    {form.custom_rules.map((cr, idx) => (
                                                        <div key={`${cr.direction}-${cr.proto}-${cr.port}-${idx}`} className="da-custom-rule-row">
                                                            <span className="guest-hint mb-0">
                                                                {cr.direction === 'device_to_source' ? 'Device -> LAN' : 'LAN -> Device'} | {cr.proto.toUpperCase()} {cr.port}{cr.port_end > cr.port ? `-${cr.port_end}` : ''}
                                                            </span>
                                                            <button type="button" className="btn-icon danger" onClick={() => removeCustomRule(idx)} title="Remove custom rule">
                                                                <Trash2 size={14} />
                                                            </button>
                                                        </div>
                                                    ))}
                                                    <div className="da-custom-rule-grid">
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
            </Modal>

            <Modal
                isOpen={Boolean(learnDevice)}
                onClose={closeLearn}
                title={learnDevice ? `Learn blocked flows: ${learnDevice.label}` : ''}
                size="lg"
                closedBy="any"
            >
                        <div className="modal-body">
                            {learnDevice && (
                            <>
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

                            <div className="da-learn-toolbar">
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
                            </>
                            )}
                        </div>
            </Modal>
    </>
);

export default DeviceAccessModals;
