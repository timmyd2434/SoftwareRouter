import React from 'react';
import { AlertCircle, RefreshCw } from 'lucide-react';
import Modal from '../../components/Modal';
import { getSwatchClass } from './swatch';

const InterfaceModals = ({
    showVLANModal, setShowVLANModal, vlanForm, setVlanForm, physicalInterfaces, handleCreateVLAN,
    showBridgeModal, setShowBridgeModal, bridgeForm, setBridgeForm, metadata, toggleBridgeMember, handleCreateBridge,
    showIPModal, setShowIPModal, ipForm, setIpForm, raForm, setRaForm, handleConfigureIP, handleConfigureIPv6, handleApplyRA,
    showLabelModal, setShowLabelModal, labelForm, setLabelForm, labelOptions, handleSetLabel,
    showDHCPModal, setShowDHCPModal, dhcpForm, setDhcpForm, handleSetDhcpConfig,
    showLeasesModal, setShowLeasesModal, leases, fetchLeases,
}) => (
    <>
            {/* Create VLAN Modal */}
            <Modal
                isOpen={showVLANModal}
                onClose={() => setShowVLANModal(false)}
                title="Create VLAN Interface"
                closedBy="closerequest"
            >
                        <div className="modal-body">
                            <div className="form-group">
                                <label>Parent Interface</label>
                                <select
                                    className="form-select"
                                    value={vlanForm.parentInterface}
                                    onChange={e => setVlanForm({ ...vlanForm, parentInterface: e.target.value })}
                                >
                                    <option value="">Select an interface...</option>
                                    {physicalInterfaces.map(iface => (
                                        <option key={iface.name} value={iface.name}>{iface.name}</option>
                                    ))}
                                </select>
                            </div>
                            <div className="form-group">
                                <label>VLAN ID (1-4094)</label>
                                <input
                                    type="number"
                                    className="form-input"
                                    min="1"
                                    max="4094"
                                    value={vlanForm.vlanId}
                                    onChange={e => setVlanForm({ ...vlanForm, vlanId: e.target.value })}
                                    placeholder="e.g., 10"
                                />
                            </div>
                            <div className="info-box">
                                <AlertCircle size={16} />
                                <span>VLAN interface will be created as {vlanForm.parentInterface && vlanForm.vlanId ? `${vlanForm.parentInterface}.${vlanForm.vlanId}` : 'parent.vlan_id'}</span>
                            </div>
                        </div>
                        <div className="modal-footer">
                            <button type="button" className="btn btn-secondary" onClick={() => setShowVLANModal(false)}>Cancel</button>
                            <button type="button" className="btn btn-primary" onClick={handleCreateVLAN}>Create VLAN</button>
                        </div>
            </Modal>

            {/* Create Bridge Modal */}
            <Modal
                isOpen={showBridgeModal}
                onClose={() => setShowBridgeModal(false)}
                title="Create Bridge Interface"
                closedBy="closerequest"
            >
                        <div className="modal-body">
                            <div className="form-group">
                                <label>Bridge Name</label>
                                <input
                                    type="text"
                                    className="form-input"
                                    value={bridgeForm.name}
                                    onChange={e => setBridgeForm({ ...bridgeForm, name: e.target.value })}
                                    placeholder="e.g., br0, br1"
                                />
                                <small className="form-hint mt-2">
                                    Must match format: br[0-9]+
                                </small>
                            </div>
                            <div className="form-group">
                                <label>Member Interfaces (select at least one)</label>
                                <div className="iface-member-list">
                                    {physicalInterfaces
                                        .filter(iface => !iface.name.includes('.')) // Exclude VLANs
                                        .map(iface => (
                                            <label key={iface.name} className="checkbox-label">
                                                <input
                                                    type="checkbox"
                                                    checked={bridgeForm.members.includes(iface.name)}
                                                    onChange={() => toggleBridgeMember(iface.name)}
                                                />
                                                {iface.name} {metadata[iface.name]?.label && `(${metadata[iface.name].label})`}
                                            </label>
                                        ))}
                                </div>
                            </div>
                            <div className="form-group checkbox-group">
                                <label className="checkbox-label">
                                    <input
                                        type="checkbox"
                                        checked={bridgeForm.stp}
                                        onChange={e => setBridgeForm({ ...bridgeForm, stp: e.target.checked })}
                                    />
                                    Enable STP (Spanning Tree Protocol)
                                </label>
                                <small className="form-hint mt-2">
                                    Prevents network loops - recommended for redundant connections
                                </small>
                            </div>
                            <div className="info-box">
                                <AlertCircle size={16} />
                                <span>
                                    Bridge combines multiple interfaces into a single L2 network segment.
                                    All member ports will share the same IP subnet and DHCP pool.
                                </span>
                            </div>
                        </div>
                        <div className="modal-footer">
                            <button type="button" className="btn btn-secondary" onClick={() => setShowBridgeModal(false)}>Cancel</button>
                            <button type="button" className="btn btn-primary" onClick={handleCreateBridge}>Create Bridge</button>
                        </div>
            </Modal>

            {/* Configure IP Modal */}
            <Modal
                isOpen={showIPModal}
                onClose={() => setShowIPModal(false)}
                title="Configure IP Address"
                closedBy="closerequest"
            >
                        <div className="modal-body">
                            <div className="form-group">
                                <label>Interface: <strong>{ipForm.interfaceName}</strong></label>
                            </div>

                            {/* IPv4 Section */}
                            <div className="divider-bottom">
                                <h4 className="mb-4 text-success">IPv4 Configuration</h4>
                                <div className="form-group">
                                    <label>Action</label>
                                    <select
                                        className="form-select"
                                        value={ipForm.action}
                                        onChange={e => setIpForm({ ...ipForm, action: e.target.value })}
                                    >
                                        <option value="add">Add IP Address</option>
                                        <option value="del">Remove IP Address</option>
                                    </select>
                                </div>
                                <div className="form-group">
                                    <label>IPv4 Address/Subnet (CIDR)</label>
                                    <input
                                        type="text"
                                        className="form-input"
                                        value={ipForm.ipAddress}
                                        onChange={e => setIpForm({ ...ipForm, ipAddress: e.target.value })}
                                        placeholder="e.g., 192.168.10.1/24"
                                    />
                                </div>
                                <button type="button" className="btn btn-primary btn-block" onClick={handleConfigureIP}>
                                    Apply IPv4 Configuration
                                </button>
                            </div>

                            {/* IPv6 Section */}
                            <div>
                                <h4 className="mb-4 text-primary">IPv6 Configuration</h4>
                                <div className="form-group">
                                    <label>Action</label>
                                    <select
                                        className="form-select"
                                        value={ipForm.action}
                                        onChange={e => setIpForm({ ...ipForm, action: e.target.value })}
                                    >
                                        <option value="add">Add IPv6 Address</option>
                                        <option value="del">Remove IPv6 Address</option>
                                    </select>
                                </div>
                                <div className="form-group">
                                    <label>IPv6 Address/Subnet (CIDR)</label>
                                    <input
                                        type="text"
                                        className="form-input"
                                        value={ipForm.ipAddressIPv6}
                                        onChange={e => setIpForm({ ...ipForm, ipAddressIPv6: e.target.value })}
                                        placeholder="e.g., 2001:db8::1/64"
                                    />
                                </div>
                                <button type="button" className="btn btn-primary btn-block" onClick={handleConfigureIPv6}>
                                    Apply IPv6 Configuration
                                </button>
                            </div>

                            {/* Router Advertisement Section */}
                            <div className="divider-top">
                                <h4 className="mb-4 text-info">Router Advertisement (SLAAC)</h4>
                                <div className="form-group checkbox-group">
                                    <label className="checkbox-label">
                                        <input
                                            type="checkbox"
                                            checked={raForm.enabled}
                                            onChange={e => setRaForm({ ...raForm, enabled: e.target.checked })}
                                        />
                                        Enable Router Advertisement
                                    </label>
                                    <small className="form-hint">
                                        Allow clients to auto-configure IPv6 addresses (SLAAC)
                                    </small>
                                </div>
                                {raForm.enabled && (
                                    <div className="form-group">
                                        <label>IPv6 Prefix to Advertise</label>
                                        <input
                                            type="text"
                                            className="form-input"
                                            value={raForm.prefix}
                                            onChange={e => setRaForm({ ...raForm, prefix: e.target.value })}
                                            placeholder="e.g., 2001:db8::/64"
                                        />
                                        <small className="form-hint">
                                            Clients will auto-configure addresses from this prefix
                                        </small>
                                    </div>
                                )}
                                <button type="button" className="btn btn-primary btn-block" onClick={handleApplyRA}>
                                    Apply Router Advertisement
                                </button>
                            </div>

                            <div className="info-box mt-4">
                                <AlertCircle size={16} />
                                <span>Use CIDR notation for subnet specification. IPv4 example: 192.168.1.1/24 | IPv6 example: 2001:db8::1/64</span>
                            </div>
                        </div>
                        <div className="modal-footer">
                            <button type="button" className="btn btn-secondary" onClick={() => setShowIPModal(false)}>Close</button>
                        </div>
            </Modal>

            {/* Set Label Modal */}
            <Modal
                isOpen={showLabelModal}
                onClose={() => setShowLabelModal(false)}
                title="Set Interface Label"
                closedBy="closerequest"
            >
                        <div className="modal-body">
                            <div className="form-group">
                                <label>Interface: <strong>{labelForm.interfaceName}</strong></label>
                            </div>
                            <div className="form-group">
                                <label>Label Type</label>
                                <div className="label-options">
                                    {labelOptions.map(option => (
                                        <button
                                            key={option.value}
                                            className={`label-option ${getSwatchClass(option.color)} ${labelForm.label === option.value ? 'selected' : ''}`}
                                            onClick={() => setLabelForm({ ...labelForm, label: option.value, color: option.color })}
                                        >
                                            <span className={`label-color ${getSwatchClass(option.color)}`}></span>
                                            {option.value}
                                        </button>
                                    ))}
                                </div>
                            </div>
                            <div className="form-group">
                                <label>Description (Optional)</label>
                                <input
                                    type="text"
                                    className="form-input"
                                    value={labelForm.description}
                                    onChange={e => setLabelForm({ ...labelForm, description: e.target.value })}
                                    placeholder="e.g., Primary WAN connection"
                                />
                            </div>
                            <div className="info-box">
                                <AlertCircle size={16} />
                                <span>Labels help you organize and identify interfaces by their role in your network</span>
                            </div>
                        </div>
                        <div className="modal-footer">
                            <button type="button" className="btn btn-secondary" onClick={() => setShowLabelModal(false)}>Cancel</button>
                            <button type="button" className="btn btn-primary" onClick={handleSetLabel}>Set Label</button>
                        </div>
            </Modal>
            {/* DHCP Configuration Modal */}
            <Modal
                isOpen={showDHCPModal}
                onClose={() => setShowDHCPModal(false)}
                title="Configure DHCP Server"
                closedBy="closerequest"
            >
                        <div className="modal-body">
                            <div className="form-group">
                                <label>Interface: <strong>{dhcpForm.interfaceName}</strong></label>
                            </div>

                            <div className="form-group checkbox-group">
                                <label className="checkbox-label">
                                    <input
                                        type="checkbox"
                                        checked={dhcpForm.enabled}
                                        onChange={e => setDhcpForm({ ...dhcpForm, enabled: e.target.checked })}
                                    />
                                    Enable DHCP Server on this interface
                                </label>
                            </div>

                            {dhcpForm.enabled && (
                                <>
                                    <div className="form-row">
                                        <div className="form-group">
                                            <label>Start IP Address</label>
                                            <input
                                                type="text"
                                                className="form-input"
                                                value={dhcpForm.startIP}
                                                onChange={e => setDhcpForm({ ...dhcpForm, startIP: e.target.value })}
                                                placeholder="e.g., 192.168.1.50"
                                            />
                                        </div>
                                        <div className="form-group">
                                            <label>End IP Address</label>
                                            <input
                                                type="text"
                                                className="form-input"
                                                value={dhcpForm.endIP}
                                                onChange={e => setDhcpForm({ ...dhcpForm, endIP: e.target.value })}
                                                placeholder="e.g., 192.168.1.150"
                                            />
                                        </div>
                                    </div>

                                    <div className="form-group">
                                        <label>Lease Time</label>
                                        <input
                                            type="text"
                                            className="form-input"
                                            value={dhcpForm.leaseTime}
                                            onChange={e => setDhcpForm({ ...dhcpForm, leaseTime: e.target.value })}
                                            placeholder="e.g., 12h, 7d"
                                        />
                                    </div>

                                    <div className="form-group">
                                        <label>Gateway IP (Optional)</label>
                                        <input
                                            type="text"
                                            className="form-input"
                                            value={dhcpForm.gateway}
                                            onChange={e => setDhcpForm({ ...dhcpForm, gateway: e.target.value })}
                                            placeholder="Leave blank for router IP"
                                        />
                                    </div>

                                    <div className="form-group">
                                        <label>DNS Servers (Optional, Comma Separated)</label>
                                        <input
                                            type="text"
                                            className="form-input"
                                            value={(dhcpForm.dnsServers || []).join(', ')}
                                            onChange={e => setDhcpForm({ ...dhcpForm, dnsServers: e.target.value.split(',').map(s => s.trim()).filter(s => s) })}
                                            placeholder="e.g., 1.1.1.1, 8.8.8.8"
                                        />
                                    </div>
                                </>
                            )}

                            {/* DHCPv6 Section */}
                            <div className="divider-top">
                                <div className="form-group checkbox-group">
                                    <label className="checkbox-label">
                                        <input
                                            type="checkbox"
                                            checked={dhcpForm.enabledIPv6}
                                            onChange={e => setDhcpForm({ ...dhcpForm, enabledIPv6: e.target.checked })}
                                        />
                                        Enable DHCPv6 Server
                                    </label>
                                    <small className="form-hint mt-2">
                                        Provide stateful IPv6 addresses to devices
                                    </small>
                                </div>

                                {dhcpForm.enabledIPv6 && (
                                    <>
                                        <div className="form-group">
                                            <label>Start IPv6 Address</label>
                                            <input
                                                type="text"
                                                className="form-input"
                                                value={dhcpForm.startIPv6}
                                                onChange={e => setDhcpForm({ ...dhcpForm, startIPv6: e.target.value })}
                                                placeholder="e.g., ::100"
                                            />
                                        </div>

                                        <div className="form-group">
                                            <label>End IPv6 Address</label>
                                            <input
                                                type="text"
                                                className="form-input"
                                                value={dhcpForm.endIPv6}
                                                onChange={e => setDhcpForm({ ...dhcpForm, endIPv6: e.target.value })}
                                                placeholder="e.g., ::200"
                                            />
                                        </div>

                                        <div className="form-group">
                                            <label>Lease Time (IPv6)</label>
                                            <input
                                                type="text"
                                                className="form-input"
                                                value={dhcpForm.leaseTimeIPv6}
                                                onChange={e => setDhcpForm({ ...dhcpForm, leaseTimeIPv6: e.target.value })}
                                                placeholder="e.g., 12h, 7d"
                                            />
                                        </div>

                                        <div className="form-group">
                                            <label>DNS Servers IPv6 (Optional, Comma Separated)</label>
                                            <input
                                                type="text"
                                                className="form-input"
                                                value={(dhcpForm.dnsServersIPv6 || []).join(', ')}
                                                onChange={e => setDhcpForm({ ...dhcpForm, dnsServersIPv6: e.target.value.split(',').map(s => s.trim()).filter(s => s) })}
                                                placeholder="e.g., 2001:4860:4860::8888"
                                            />
                                        </div>
                                    </>
                                )}
                            </div>

                            <div className="info-box">
                                <AlertCircle size={16} />
                                <span>DHCP allows devices to automatically get IP addresses when connecting to this interface.</span>
                            </div>
                        </div>
                        <div className="modal-footer">
                            <button type="button" className="btn btn-secondary" onClick={() => setShowDHCPModal(false)}>Cancel</button>
                            <button type="button" className="btn btn-primary" onClick={handleSetDhcpConfig}>Save Configuration</button>
                        </div>
            </Modal>

            {/* Leases Modal */}
            <Modal
                isOpen={showLeasesModal}
                onClose={() => setShowLeasesModal(false)}
                title="Active DHCP Leases"
                size="xl"
                closedBy="any"
            >
                        <div className="modal-body">
                            <div className="leases-table-container table-container">
                                {leases.length === 0 ? (
                                    <div className="empty-state">No active leases found</div>
                                ) : (
                                    <table className="data-table">
                                        <thead>
                                            <tr>
                                                <th>IP Address</th>
                                                <th>MAC Address</th>
                                                <th>Hostname</th>
                                                <th>Expires</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {leases.map((lease, idx) => (
                                                <tr key={idx}>
                                                    <td>{lease.ip}</td>
                                                    <td>{lease.mac}</td>
                                                    <td>{lease.hostname}</td>
                                                    <td>{lease.expires}</td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                )}
                            </div>
                        </div>
                        <div className="modal-footer">
                            <button type="button" className="btn btn-primary" onClick={fetchLeases}>
                                <RefreshCw size={16} /> Refresh
                            </button>
                            <button type="button" className="btn btn-secondary" onClick={() => setShowLeasesModal(false)}>Close</button>
                        </div>
            </Modal>
    </>
);

export default InterfaceModals;
