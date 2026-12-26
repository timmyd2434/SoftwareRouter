import React, { useEffect, useState } from 'react';
import { Power, Plus, Trash2 } from 'lucide-react';
import './WakeOnLAN.css';
import { API_ENDPOINTS, authFetch, readApiError } from '../apiConfig';
import { useConfirm, useNotify } from '../components/FeedbackContext';
import Modal from '../components/Modal';
import { formatMACInput } from '../utils/format';

const WakeOnLAN = () => {
    const confirm = useConfirm();
    const notify = useNotify();
    const [devices, setDevices] = useState([]);
    const [loading, setLoading] = useState(true);
    const [showModal, setShowModal] = useState(false);
    const [quickMAC, setQuickMAC] = useState('');
    const [waking, setWaking] = useState(null);
    const [message, setMessage] = useState(null);

    // New device form
    const [deviceForm, setDeviceForm] = useState({
        name: '',
        macAddress: '',
        ipAddress: ''
    });

    // Fetch saved devices
    const fetchDevices = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.WOL_DEVICES);
            const data = await res.json();
            setDevices(Array.isArray(data) ? data : []);
        } catch (err) {
            console.error("Failed to fetch devices:", err);
            setDevices([]);
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        fetchDevices();
    }, []);

    // Wake device by MAC
    const wakeDevice = async (macAddress, deviceName = null) => {
        setWaking(macAddress);
        setMessage(null);

        try {
            const res = await authFetch(API_ENDPOINTS.WOL_WAKE, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ macAddress })
            });

            if (res.ok) {
                await res.json();
                setMessage({ type: 'success', text: deviceName ? `✓ Waking ${deviceName}...` : '✓ Magic packet sent!' });
                if (!deviceName) setQuickMAC(''); // Clear quick wake input
            } else {
                const detail = await readApiError(res, 'Failed to send magic packet');
                setMessage({ type: 'error', text: `Failed: ${detail}` });
            }
        } catch (err) {
            setMessage({ type: 'error', text: `Error: ${err.message}` });
        } finally {
            setWaking(null);
            setTimeout(() => setMessage(null), 5000);
        }
    };

    // Save new device
    const saveDevice = async () => {
        if (!deviceForm.name || !deviceForm.macAddress) {
            notify('Name and MAC address are required', 'warning');
            return;
        }

        try {
            const res = await authFetch(API_ENDPOINTS.WOL_DEVICES, {
                method: 'POST',
                body: JSON.stringify(deviceForm)
            });

            if (res.ok) {
                setShowModal(false);
                setDeviceForm({ name: '', macAddress: '', ipAddress: '' });
                fetchDevices();
                setMessage({ type: 'success', text: '✓ Device saved!' });
                setTimeout(() => setMessage(null), 3000);
            } else {
                const detail = await readApiError(res, 'Failed to save device');
                notify(`Failed to save device: ${detail}`, 'danger');
            }
        } catch (err) {
            notify(`Error: ${err.message}`, 'danger');
        }
    };

    // Delete device
    const deleteDevice = async (name) => {
        if (!(await confirm(`Delete device "${name}"?`))) {
            return;
        }

        try {
            const res = await authFetch(`${API_ENDPOINTS.WOL_DEVICES}?name=${encodeURIComponent(name)}`, {
                method: 'DELETE'
            });

            if (res.ok) {
                fetchDevices();
                setMessage({ type: 'success', text: '✓ Device deleted' });
                setTimeout(() => setMessage(null), 3000);
            } else {
                const detail = await readApiError(res, 'Failed to delete device');
                notify(`Failed to delete device: ${detail}`, 'danger');
            }
        } catch (err) {
            notify(`Error: ${err.message}`, 'danger');
        }
    };

    return (
        <div className="wol-container">
            <div className="page-header">
                <div>
                    <h1 className="page-title">
                        <Power size={28} className="title-icon" />
                        Wake-on-LAN
                    </h1>
                    <p className="page-subtitle">Wake sleeping devices on your network</p>
                </div>
            </div>

            {message && (
                <div className={`alert ${message.type === 'success' ? 'alert-success' : 'alert-danger'}`}>
                    {message.text}
                </div>
            )}

            {/* Saved Devices Section */}
            <div className="glass-panel mb-6">
                <div className="panel-header">
                    <div>
                        <h3>Saved Devices</h3>
                        <p className="panel-subtitle">Manage frequently-woken devices</p>
                    </div>
                    <button type="button" className="btn btn-primary" onClick={() => setShowModal(true)}>
                        <Plus size={18} />
                        Add Device
                    </button>
                </div>

                <div className="devices-grid">
                    {loading ? (
                        <div className="loading-state">Loading devices...</div>
                    ) : devices.length === 0 ? (
                        <div className="empty-state">
                            <Power size={48} className="opacity-30 mb-4" />
                            <p>No saved devices</p>
                            <p className="text-sm text-muted">
                                Add devices for quick wake access
                            </p>
                        </div>
                    ) : (
                        devices.map((device) => (
                            <div key={device.name} className="device-card">
                                <div className="device-info">
                                    <h4>{device.name}</h4>
                                    <div className="device-mac">{device.macAddress}</div>
                                    {device.ipAddress && (
                                        <div className="device-ip">
                                            {device.ipAddress}
                                            {device.interface ? ` (${device.interface})` : ''}
                                        </div>
                                    )}
                                </div>
                                <div className="device-actions">
                                    <button
                                        type="button"
                                        className="btn btn-primary"
                                        onClick={() => wakeDevice(device.macAddress, device.name)}
                                        disabled={waking === device.macAddress}
                                    >
                                        <Power size={16} />
                                        {waking === device.macAddress ? 'Waking...' : 'Wake'}
                                    </button>
                                    {device.source !== 'device_access' && (
                                        <button
                                            type="button"
                                            className="btn-icon danger"
                                            onClick={() => deleteDevice(device.name)}
                                            title="Delete Device"
                                        >
                                            <Trash2 size={16} />
                                        </button>
                                    )}
                                </div>
                            </div>
                        ))
                    )}
                </div>
            </div>

            {/* Quick Wake Section */}
            <div className="glass-panel">
                <div className="panel-body">
                    <h3 className="mb-0">Quick Wake</h3>
                    <p className="panel-subtitle mb-4">
                        Wake a device without saving it
                    </p>

                    <div className="quick-wake-form">
                        <div className="form-group flex-1">
                            <label>MAC Address</label>
                            <input
                                type="text"
                                className="form-input"
                                placeholder="AA:BB:CC:DD:EE:FF"
                                value={quickMAC}
                                onChange={(e) => setQuickMAC(formatMACInput(e.target.value))}
                                onKeyPress={(e) => {
                                    if (e.key === 'Enter' && quickMAC) {
                                        wakeDevice(quickMAC);
                                    }
                                }}
                            />
                        </div>
                        <button
                            type="button"
                            className="btn btn-primary"
                            onClick={() => wakeDevice(quickMAC)}
                            disabled={!quickMAC || waking === quickMAC}
                        >
                            <Power size={18} />
                            {waking === quickMAC ? 'Waking...' : 'Wake Device'}
                        </button>
                    </div>

                    <div className="info-box mt-4">
                        <strong>Note:</strong> Device must be on the same network and have Wake-on-LAN enabled in BIOS/UEFI settings.
                    </div>
                </div>
            </div>

            {/* Add Device Modal */}
            <Modal
                isOpen={showModal}
                onClose={() => setShowModal(false)}
                title="Add Device"
                closedBy="closerequest"
            >
                        <div className="modal-body">
                            <div className="form-group">
                                <label>Device Name *</label>
                                <input
                                    type="text"
                                    className="form-input"
                                    placeholder="Office Desktop"
                                    value={deviceForm.name}
                                    onChange={(e) => setDeviceForm({ ...deviceForm, name: e.target.value })}
                                />
                            </div>

                            <div className="form-group">
                                <label>MAC Address *</label>
                                <input
                                    type="text"
                                    className="form-input"
                                    placeholder="AA:BB:CC:DD:EE:FF"
                                    value={deviceForm.macAddress}
                                    onChange={(e) => setDeviceForm({ ...deviceForm, macAddress: formatMACInput(e.target.value) })}
                                />
                            </div>

                            <div className="form-group">
                                <label>IP Address (Optional)</label>
                                <input
                                    type="text"
                                    className="form-input"
                                    placeholder="192.168.1.100"
                                    value={deviceForm.ipAddress}
                                    onChange={(e) => setDeviceForm({ ...deviceForm, ipAddress: e.target.value })}
                                />
                                <small className="form-hint">For reference only, not used for waking</small>
                            </div>
                        </div>
                        <div className="modal-footer">
                            <button type="button" className="btn btn-secondary" onClick={() => setShowModal(false)}>Cancel</button>
                            <button type="button" className="btn btn-primary" onClick={saveDevice}>Save Device</button>
                        </div>
            </Modal>
        </div>
    );
};

export default WakeOnLAN;
