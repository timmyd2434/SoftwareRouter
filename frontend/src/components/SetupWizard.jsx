import React, { useState, useEffect } from 'react';
import { Loader2 } from 'lucide-react';
import { authFetch } from '../apiConfig';
import './SetupWizard.css';

export default function SetupWizard({ show, onComplete }) {
    const [interfaces, setInterfaces] = useState([]);
    const [selectedWAN, setSelectedWAN] = useState('');
    const [selectedLANs, setSelectedLANs] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');
    const [lockdown, setLockdown] = useState(true);

    useEffect(() => {
        if (show) {
            fetchInterfaces();
        }
    }, [show]);

    const fetchInterfaces = async () => {
        try {
            const response = await authFetch('/api/interfaces');

            if (!response.ok) throw new Error('Failed to fetch interfaces');

            const data = await response.json();
            setInterfaces(data.interfaces || []);
            setLoading(false);
        } catch (err) {
            setError(err.message);
            setLoading(false);
        }
    };

    const handleComplete = async () => {
        if (!selectedWAN) {
            setError('Please select a WAN interface');
            return;
        }

        if (selectedLANs.length === 0) {
            setError('Please select at least one LAN interface');
            return;
        }

        try {
            setLoading(true);
            // Build updates array
            const updates = interfaces.map(iface => {
                let label = 'None';
                if (iface.name === selectedWAN) label = 'WAN';
                if (selectedLANs.includes(iface.name)) label = 'LAN';

                return {
                    interface: iface.name,
                    label: label
                };
            });

            // Apply configuration
            const response = await authFetch('/api/interface/metadata/bulk', {
                method: 'POST',
                body: JSON.stringify({ updates })
            });

            if (!response.ok) throw new Error('Failed to save configuration');

            // Close the provisioning window (WAN SSH/DNS) unless the operator opted out
            if (lockdown) {
                const lock = await authFetch('/api/system/lockdown', {
                    method: 'POST',
                    body: JSON.stringify({ close_webui_wan: false })
                });
                if (!lock.ok) throw new Error('Configuration saved, but lockdown failed. Use Settings to retry.');
            }

            setLoading(false);
            onComplete();
        } catch (err) {
            setError(err.message);
            setLoading(false);
        }
    };

    const upInterfaces = interfaces.filter(i => i.state === 'UP');
    const availableLANs = upInterfaces.filter(i => i.name !== selectedWAN);

    if (!show) return null;

    return (
        <div className="modal-overlay">
            <div className="modal-content modal-lg">
                <div className="modal-header setup-wizard-header">
                    <h5 className="modal-title">
                        Initial Setup Wizard
                    </h5>
                </div>
                <div className="modal-body">
                    {loading && !interfaces.length ? (
                        <div className="setup-wizard-loading">
                            <Loader2 className="spin" size={40} />
                            <p>Loading network interfaces...</p>
                        </div>
                    ) : (
                        <>
                            <div className="alert alert-info">
                                <div>
                                    <strong>Welcome to SoftRouter!</strong>
                                    <br />
                                    Please identify your WAN (internet) and LAN (internal network) interfaces.
                                    This is required to configure firewall rules correctly.
                                </div>
                            </div>

                            {error && (
                                <div className="alert alert-danger">
                                    <span>{error}</span>
                                    <button
                                        type="button"
                                        className="modal-close setup-wizard-alert-dismiss"
                                        onClick={() => setError('')}
                                        aria-label="Dismiss error"
                                    >
                                        &times;
                                    </button>
                                </div>
                            )}

                            <label className="form-check" htmlFor="lockdown-after-setup">
                                <input
                                    className="form-check-input"
                                    type="checkbox"
                                    id="lockdown-after-setup"
                                    checked={lockdown}
                                    onChange={(e) => setLockdown(e.target.checked)}
                                />
                                <span className="form-check-label">
                                    <strong>Lock down WAN access after setup</strong> (recommended).
                                    Closes SSH and DNS on the internet-facing interface. They stay open on your LAN.
                                </span>
                            </label>

                            <div className="setup-wizard-section">
                                <div className="setup-wizard-section-header wan">
                                    <strong>Step 1:</strong> Select WAN Interface (Internet Connection)
                                </div>
                                <div className="setup-wizard-section-body">
                                    {upInterfaces.length === 0 ? (
                                        <div className="alert alert-warning">
                                            No active interfaces found. Please ensure at least one interface is connected.
                                        </div>
                                    ) : (
                                        upInterfaces.map(iface => (
                                            <label key={iface.name} className="setup-wizard-option" htmlFor={`wan-${iface.name}`}>
                                                <input
                                                    className="form-check-input"
                                                    type="radio"
                                                    name="wan"
                                                    id={`wan-${iface.name}`}
                                                    value={iface.name}
                                                    checked={selectedWAN === iface.name}
                                                    onChange={(e) => {
                                                        setSelectedWAN(e.target.value);
                                                        setSelectedLANs(selectedLANs.filter(n => n !== e.target.value));
                                                    }}
                                                />
                                                <span className="setup-wizard-option-content">
                                                    <span>
                                                        <strong>{iface.name}</strong>
                                                        {iface.ipv4 && <span className="text-muted"> ({iface.ipv4})</span>}
                                                    </span>
                                                    <small className="text-muted monospace">{iface.mac}</small>
                                                </span>
                                            </label>
                                        ))
                                    )}
                                </div>
                            </div>

                            <div className="setup-wizard-section">
                                <div className="setup-wizard-section-header lan">
                                    <strong>Step 2:</strong> Select LAN Interfaces (Internal Network)
                                </div>
                                <div className="setup-wizard-section-body">
                                    {!selectedWAN ? (
                                        <div className="alert alert-info">
                                            Please select a WAN interface first
                                        </div>
                                    ) : availableLANs.length === 0 ? (
                                        <div className="alert alert-warning">
                                            No additional interfaces available for LAN
                                        </div>
                                    ) : (
                                        availableLANs.map(iface => (
                                            <label key={iface.name} className="setup-wizard-option" htmlFor={`lan-${iface.name}`}>
                                                <input
                                                    className="form-check-input"
                                                    type="checkbox"
                                                    id={`lan-${iface.name}`}
                                                    value={iface.name}
                                                    checked={selectedLANs.includes(iface.name)}
                                                    onChange={(e) => {
                                                        if (e.target.checked) {
                                                            setSelectedLANs([...selectedLANs, iface.name]);
                                                        } else {
                                                            setSelectedLANs(selectedLANs.filter(n => n !== iface.name));
                                                        }
                                                    }}
                                                />
                                                <span className="setup-wizard-option-content">
                                                    <span>
                                                        <strong>{iface.name}</strong>
                                                        {iface.ipv4 && <span className="text-muted"> ({iface.ipv4})</span>}
                                                    </span>
                                                    <small className="text-muted monospace">{iface.mac}</small>
                                                </span>
                                            </label>
                                        ))
                                    )}
                                </div>
                            </div>

                            {selectedWAN && selectedLANs.length > 0 && (
                                <div className="alert alert-success setup-wizard-summary">
                                    <div>
                                        <strong>Configuration Summary:</strong>
                                        <ul>
                                            <li><strong>WAN:</strong> {selectedWAN}</li>
                                            <li><strong>LAN:</strong> {selectedLANs.join(', ')}</li>
                                        </ul>
                                    </div>
                                </div>
                            )}
                        </>
                    )}
                </div>
                <div className="modal-footer">
                    <button
                        type="button"
                        className="btn btn-primary btn-lg btn-block"
                        onClick={handleComplete}
                        disabled={!selectedWAN || selectedLANs.length === 0 || loading}
                    >
                        {loading ? (
                            <>
                                <Loader2 className="spin" size={18} />
                                Applying Configuration...
                            </>
                        ) : (
                            'Complete Setup'
                        )}
                    </button>
                </div>
            </div>
        </div>
    );
}
