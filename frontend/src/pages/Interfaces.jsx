import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Network, Plus, Trash2, Settings, Power, RefreshCw, AlertCircle } from 'lucide-react';
import './Interfaces.css';
import { API_ENDPOINTS, authFetch, readApiError } from '../apiConfig';
import { useConfirm, useNotify } from '../components/FeedbackContext';
import { usePolling } from '../hooks/usePolling';
import { getSwatchClass } from './interfaces/swatch';
import InterfaceCard from './interfaces/InterfaceCard';
import InterfaceModals from './interfaces/InterfaceModals';

const Interfaces = () => {
    const confirm = useConfirm();
    const notify = useNotify();
    const [searchParams, setSearchParams] = useSearchParams();
    const [interfaces, setInterfaces] = useState([]);
    const [metadata, setMetadata] = useState({});
    const [dhcpConfigs, setDhcpConfigs] = useState({});
    const [loading, setLoading] = useState(true);
    const [showVLANModal, setShowVLANModal] = useState(false);
    const [showBridgeModal, setShowBridgeModal] = useState(false);
    const [showIPModal, setShowIPModal] = useState(false);
    const [showLabelModal, setShowLabelModal] = useState(false);
    const [showDHCPModal, setShowDHCPModal] = useState(false);
    const [showLeasesModal, setShowLeasesModal] = useState(false);
    const [leases, setLeases] = useState([]);
    const [bridges, setBridges] = useState([]);

    const [vlanForm, setVlanForm] = useState({
        parentInterface: '',
        vlanId: ''
    });

    const [bridgeForm, setBridgeForm] = useState({
        name: '',
        members: [],
        stp: false
    });

    const [ipForm, setIpForm] = useState({
        interfaceName: '',
        ipAddress: '',      // IPv4 address
        ipAddressIPv6: '',  // IPv6 address (separate field!)
        action: 'add'
    });

    const [labelForm, setLabelForm] = useState({
        interfaceName: '',
        label: '',
        description: '',
        color: '#3b82f6'
    });

    const [dhcpForm, setDhcpForm] = useState({
        interfaceName: '',
        enabled: false,
        startIP: '',
        endIP: '',
        leaseTime: '12h',
        gateway: '',
        dnsServers: [],
        // DHCPv6 fields
        enabledIPv6: false,
        startIPv6: '',
        endIPv6: '',
        leaseTimeIPv6: '12h',
        dnsServersIPv6: []
    });

    const [raForm, setRaForm] = useState({
        interfaceName: '',
        enabled: false,
        prefix: '',
        dnsServers: []
    });

    const labelOptions = [
        { value: 'WAN', color: '#ef4444' },
        { value: 'LAN', color: '#22c55e' },
        { value: 'DMZ', color: '#f59e0b' },
        { value: 'Guest', color: '#8b5cf6' },
        { value: 'IoT', color: '#ec4899' },
        { value: 'Management', color: '#06b6d4' },
        { value: 'Trunk', color: '#6366f1' }
    ];

    const fetchInterfaces = () => {
        setLoading(true);
        authFetch(API_ENDPOINTS.INTERFACES)
            .then(res => res.json())
            .then(data => {
                setInterfaces(data);
                setLoading(false);
            })
            .catch(err => {
                console.error(err);
                setLoading(false);
            });
    };

    const fetchMetadata = () => {
        authFetch(API_ENDPOINTS.INTERFACE_METADATA)
            .then(res => res.json())
            .then(data => {
                setMetadata(data || {});
            })
            .catch(err => {
                console.error('Failed to load metadata:', err);
            });
    };

    const fetchDhcpConfig = () => {
        authFetch(API_ENDPOINTS.DHCP_CONFIG)
            .then(res => res.json())
            .then(data => {
                setDhcpConfigs(data.configs || {});
            })
            .catch(err => {
                console.error('Failed to load DHCP config:', err);
            });
    };

    const fetchLeases = () => {
        authFetch(API_ENDPOINTS.DHCP_LEASES)
            .then(res => res.json())
            .then(data => {
                setLeases(data || []);
            })
            .catch(err => {
                console.error('Failed to load DHCP leases:', err);
            });
    };

    const fetchBridges = () => {
        authFetch(API_ENDPOINTS.BRIDGES)
            .then(res => res.json())
            .then(data => {
                setBridges(data || []);
            })
            .catch(err => {
                console.error('Failed to load bridges:', err);
            });
    };

    const openLeasesModal = () => {
        fetchLeases();
        setShowLeasesModal(true);
    };

    const handleCreateVLAN = async () => {
        if (!vlanForm.parentInterface || !vlanForm.vlanId) {
            notify('Please fill in all fields', 'warning');
            return;
        }

        const vlanId = parseInt(vlanForm.vlanId, 10);
        if (vlanId < 1 || vlanId > 4094) {
            notify('VLAN ID must be between 1 and 4094', 'warning');
            return;
        }

        try {
            const res = await authFetch(API_ENDPOINTS.INTERFACE_VLAN, {
                method: 'POST',
                body: JSON.stringify({
                    parentInterface: vlanForm.parentInterface,
                    vlanId: vlanId
                })
            });

            if (res.ok) {
                const result = await res.json();
                notify(`VLAN created: ${result.interface}`, 'success');
                setShowVLANModal(false);
                setVlanForm({ parentInterface: '', vlanId: '' });
                fetchInterfaces();
            } else {
                notify(`Failed to create VLAN: ${await readApiError(res, 'Request failed')}`, 'danger');
            }
        } catch (err) {
            notify(`Error: ${err.message}`, 'danger');
        }
    };

    const handleDeleteVLAN = async (interfaceName) => {
        if (!interfaceName.includes('.')) {
            notify('Can only delete VLAN interfaces', 'warning');
            return;
        }

        if (!(await confirm(`Delete VLAN interface ${interfaceName}?`))) return;

        try {
            const res = await authFetch(`${API_ENDPOINTS.INTERFACE_VLAN}?interface=${encodeURIComponent(interfaceName)}`, {
                method: 'DELETE'
            });

            if (res.ok) {
                notify(`VLAN ${interfaceName} deleted`, 'success');
                fetchInterfaces();
            } else {
                notify(`Failed to delete VLAN: ${await readApiError(res, 'Request failed')}`, 'danger');
            }
        } catch (err) {
            notify(`Error: ${err.message}`, 'danger');
        }
    };

    const handleCreateBridge = async () => {
        if (!bridgeForm.name || bridgeForm.members.length === 0) {
            notify('Please enter a bridge name and select at least one member interface', 'warning');
            return;
        }

        if (!/^br[0-9]+$/.test(bridgeForm.name)) {
            notify('Bridge name must match pattern: br[0-9]+ (e.g., br0, br1)', 'warning');
            return;
        }

        try {
            const res = await authFetch(API_ENDPOINTS.BRIDGES, {
                method: 'POST',
                body: JSON.stringify({
                    name: bridgeForm.name,
                    members: bridgeForm.members,
                    stp: bridgeForm.stp
                })
            });

            if (res.ok) {
                const result = await res.json();
                notify(result.message || `Bridge ${bridgeForm.name} created successfully`, 'success');
                setShowBridgeModal(false);
                setBridgeForm({ name: '', members: [], stp: false });
                fetchInterfaces();
                fetchBridges();
            } else {
                notify(`Failed to create bridge: ${await readApiError(res, 'Request failed')}`, 'danger');
            }
        } catch (err) {
            notify(`Error: ${err.message}`, 'danger');
        }
    };

    const handleDeleteBridge = async (bridgeName) => {
        if (!(await confirm(`Delete bridge ${bridgeName}? All member interfaces will be released.`))) return;

        try {
            const res = await authFetch(`${API_ENDPOINTS.BRIDGES}?name=${encodeURIComponent(bridgeName)}`, {
                method: 'DELETE'
            });

            if (res.ok) {
                notify(`Bridge ${bridgeName} deleted successfully`, 'success');
                fetchInterfaces();
                fetchBridges();
            } else {
                notify(`Failed to delete bridge: ${await readApiError(res, 'Request failed')}`, 'danger');
            }
        } catch (err) {
            notify(`Error: ${err.message}`, 'danger');
        }
    };

    const handleRemoveBridgeMember = async (bridgeName, member) => {
        if (!(await confirm(`Remove ${member} from bridge ${bridgeName}?`))) return;

        try {
            const res = await authFetch(API_ENDPOINTS.BRIDGE_MEMBER, {
                method: 'DELETE',
                body: JSON.stringify({ bridgeName, member })
            });

            if (res.ok) {
                fetchInterfaces();
                fetchBridges();
                notify(`Removed ${member} from ${bridgeName}`, 'success');
            } else {
                notify(`Failed to remove member: ${await readApiError(res, 'Request failed')}`, 'danger');
            }
        } catch (err) {
            notify(`Error: ${err.message}`, 'danger');
        }
    };

    const toggleBridgeMember = (ifaceName) => {
        setBridgeForm(prev => ({
            ...prev,
            members: prev.members.includes(ifaceName)
                ? prev.members.filter(m => m !== ifaceName)
                : [...prev.members, ifaceName]
        }));
    };

    const handleConfigureIP = async () => {
        if (!ipForm.ipAddress.includes('/')) {
            notify('IP address must include CIDR notation (e.g., 192.168.1.1/24)', 'warning');
            return;
        }

        try {
            const res = await authFetch(API_ENDPOINTS.INTERFACE_IP, {
                method: 'POST',
                body: JSON.stringify(ipForm)
            });

            if (res.ok) {
                const result = await res.json();
                notify(result.message, 'success');
                setShowIPModal(false);
                setIpForm({ interfaceName: '', ipAddress: '', ipAddressIPv6: '', action: 'add' });
                fetchInterfaces();
            } else {
                notify(`Failed to configure IP: ${await readApiError(res, 'Request failed')}`, 'danger');
            }
        } catch (err) {
            notify(`Error: ${err.message}`, 'danger');
        }
    };

    const handleConfigureIPv6 = async () => {
        if (!ipForm.ipAddressIPv6.includes('/')) {
            notify('IPv6 address must include CIDR notation (e.g., 2001:db8::1/64)', 'warning');
            return;
        }

        // Basic IPv6 format validation
        if (!ipForm.ipAddressIPv6.includes(':')) {
            notify('Invalid IPv6 address format. IPv6 addresses must contain colons.', 'warning');
            return;
        }

        try {
            const res = await authFetch(API_ENDPOINTS.CONFIGURE_IPV6, {
                method: 'POST',
                body: JSON.stringify({
                    interfaceName: ipForm.interfaceName,
                    ipAddress: ipForm.ipAddressIPv6,
                    action: ipForm.action
                })
            });

            if (res.ok) {
                const result = await res.json();
                notify(result.message, 'success');
                setIpForm({ interfaceName: '', ipAddress: '', ipAddressIPv6: '', action: 'add' });
                fetchInterfaces();
            } else {
                notify(`Failed to configure IPv6: ${await readApiError(res, 'Request failed')}`, 'danger');
            }
        } catch (err) {
            notify(`Error: ${err.message}`, 'danger');
        }
    };

    const handleApplyRA = async () => {
        // Validate prefix if RA is enabled
        if (raForm.enabled && !raForm.prefix) {
            notify('IPv6 prefix is required when enabling Router Advertisement (e.g., 2001:db8::/64)', 'warning');
            return;
        }

        try {
            const res = await authFetch(API_ENDPOINTS.RA_CONFIG, {
                method: 'POST',
                body: JSON.stringify({
                    interface: raForm.interfaceName,
                    enabled: raForm.enabled,
                    prefix: raForm.prefix,
                    dnsServers: raForm.dnsServers
                })
            });

            if (res.ok) {
                const result = await res.json();
                notify(result.message, 'success');
                // Don't close modal, user might want to configure both IPv4/IPv6/RA
            } else {
                notify(`Failed to configure Router Advertisement: ${await readApiError(res, 'Request failed')}`, 'danger');
            }
        } catch (err) {
            notify(`Error: ${err.message}`, 'danger');
        }
    };

    const handleToggleInterface = async (interfaceName, currentState) => {
        const newState = currentState ? 'down' : 'up';

        if (!(await confirm(`Set ${interfaceName} to ${newState.toUpperCase()}?`))) return;

        try {
            const res = await authFetch(API_ENDPOINTS.INTERFACE_STATE, {
                method: 'POST',
                body: JSON.stringify({
                    interfaceName: interfaceName,
                    state: newState
                })
            });

            if (res.ok) {
                fetchInterfaces();
            } else {
                notify(`Failed to change interface state: ${await readApiError(res, 'Request failed')}`, 'danger');
            }
        } catch (err) {
            notify(`Error: ${err.message}`, 'danger');
        }
    };

    const openLabelModal = (interfaceName) => {
        const existingMeta = metadata[interfaceName] || {};
        setLabelForm({
            interfaceName,
            label: existingMeta.label || '',
            description: existingMeta.description || '',
            color: existingMeta.color || '#3b82f6'
        });
        setShowLabelModal(true);
    };

    const handleSetLabel = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.INTERFACE_LABEL, {
                method: 'POST',
                body: JSON.stringify(labelForm)
            });

            if (res.ok) {
                setShowLabelModal(false);
                fetchMetadata();
                notify('Interface label updated', 'success');
            } else {
                notify(`Failed to set label: ${await readApiError(res, 'Request failed')}`, 'danger');
            }
        } catch (err) {
            notify(`Error: ${err.message}`, 'danger');
        }
    };

    const openIPModal = async (interfaceName) => {
        setIpForm({ interfaceName, ipAddress: '', ipAddressIPv6: '', action: 'add' });

        // Load RA configuration for this interface
        try {
            const res = await authFetch(API_ENDPOINTS.RA_CONFIG);
            if (res.ok) {
                const raConfigs = await res.json();
                const raConfig = raConfigs[interfaceName];
                if (raConfig) {
                    setRaForm({
                        interfaceName,
                        enabled: raConfig.enabled || false,
                        prefix: raConfig.prefix || '',
                        dnsServers: raConfig.dnsServers || []
                    });
                } else {
                    setRaForm({ interfaceName, enabled: false, prefix: '', dnsServers: [] });
                }
            }
        } catch (err) {
            console.error('Failed to load RA config:', err);
            setRaForm({ interfaceName, enabled: false, prefix: '', dnsServers: [] });
        }

        setShowIPModal(true);
    };

    const openDHCPModal = (interfaceName) => {
        const existingConfig = dhcpConfigs[interfaceName] || {
            enabled: false,
            startIP: '',
            endIP: '',
            leaseTime: '12h',
            gateway: '',
            dnsServers: [],
            enabledIPv6: false,
            startIPv6: '',
            endIPv6: '',
            leaseTimeIPv6: '12h',
            dnsServersIPv6: []
        };

        setDhcpForm({
            interfaceName,
            enabled: existingConfig.enabled,
            startIP: existingConfig.startIP || '',
            endIP: existingConfig.endIP || '',
            leaseTime: existingConfig.leaseTime || '12h',
            gateway: existingConfig.gateway || '',
            dnsServers: existingConfig.dnsServers || [],
            enabledIPv6: existingConfig.enabledIPv6 || false,
            startIPv6: existingConfig.startIPv6 || '',
            endIPv6: existingConfig.endIPv6 || '',
            leaseTimeIPv6: existingConfig.leaseTimeIPv6 || '12h',
            dnsServersIPv6: existingConfig.dnsServersIPv6 || []
        });
        setShowDHCPModal(true);
    };

    const handleSetDhcpConfig = async () => {
        // Simple validation
        if (dhcpForm.enabled && (!dhcpForm.startIP || !dhcpForm.endIP)) {
            notify('Start IP and End IP are required when DHCP is enabled', 'warning');
            return;
        }

        try {
            const res = await authFetch(API_ENDPOINTS.DHCP_CONFIG, {
                method: 'POST',
                body: JSON.stringify({
                    interfaceName: dhcpForm.interfaceName,
                    config: {
                        enabled: dhcpForm.enabled,
                        startIP: dhcpForm.startIP,
                        endIP: dhcpForm.endIP,
                        leaseTime: dhcpForm.leaseTime,
                        gateway: dhcpForm.gateway,
                        dnsServers: dhcpForm.dnsServers,
                        // DHCPv6 fields
                        enabledIPv6: dhcpForm.enabledIPv6,
                        startIPv6: dhcpForm.startIPv6,
                        endIPv6: dhcpForm.endIPv6,
                        leaseTimeIPv6: dhcpForm.leaseTimeIPv6,
                        dnsServersIPv6: dhcpForm.dnsServersIPv6
                    }
                })
            });

            if (res.ok) {
                setShowDHCPModal(false);
                fetchDhcpConfig();
                notify('DHCP configuration saved', 'success');
            } else {
                notify(`Failed to set DHCP config: ${await readApiError(res, 'Request failed')}`, 'danger');
            }
        } catch (err) {
            notify(`Error: ${err.message}`, 'danger');
        }
    };

    usePolling(() => {
        fetchInterfaces();
        fetchMetadata();
        fetchDhcpConfig();
        fetchBridges();
    }, 15000);

    useEffect(() => {
        const configureTarget = searchParams.get('configure');
        if (!configureTarget || interfaces.length === 0) return;
        if (interfaces.some(i => i.name === configureTarget)) {
            setSearchParams({}, { replace: true });
            const timer = setTimeout(() => {
                openIPModal(configureTarget);
            }, 0);
            return () => clearTimeout(timer);
        }
    }, [searchParams, interfaces, setSearchParams]);

    const physicalInterfaces = interfaces.filter(i => !i.name.includes('.') && !i.name.match(/^br\d+$/));
    const vlanInterfaces = interfaces.filter(i => i.name.includes('.'));

    return (
        <div className="interfaces-container">
            <div className="section-header">
                <div>
                    <h2>Network Interfaces</h2>
                    <span className="subtitle">Physical and Virtual Adapters</span>
                </div>
                <div className="header-actions">
                    <button type="button" className="btn-icon" onClick={fetchInterfaces} title="Refresh">
                        <RefreshCw size={20} className={loading ? "spin" : ""} />
                    </button>
                    <button type="button" className="btn btn-primary" onClick={openLeasesModal}>
                        <Network size={18} />
                        Active Leases
                    </button>
                    <button type="button" className="btn btn-primary" onClick={() => setShowVLANModal(true)}>
                        <Plus size={18} />
                        Create VLAN
                    </button>
                    <button type="button" className="btn btn-primary" onClick={() => setShowBridgeModal(true)}>
                        <Plus size={18} />
                        Create Bridge
                    </button>
                </div>
            </div>

            {loading && interfaces.length === 0 ? (
                <div className="loading-state">Loading interfaces...</div>
            ) : (
                <>
                    {/* Physical Interfaces */}
                    <div className="interface-section">
                        <h3 className="section-title">Physical Interfaces</h3>
                        <div className="interface-grid">
                            {physicalInterfaces.map((iface) => (
                                <InterfaceCard
                                    key={iface.index}
                                    iface={iface}
                                    metadata={metadata[iface.name]}
                                    dhcpConfig={dhcpConfigs[iface.name]}
                                    onToggle={handleToggleInterface}
                                    onConfigureIP={openIPModal}
                                    onConfigureDHCP={openDHCPModal}
                                    onSetLabel={openLabelModal}
                                    onDelete={null}
                                />
                            ))}
                        </div>
                    </div>

                    {/* VLAN Interfaces */}
                    {vlanInterfaces.length > 0 && (
                        <div className="interface-section">
                            <h3 className="section-title">VLAN Interfaces</h3>
                            <div className="interface-grid">
                                {vlanInterfaces.map((iface) => (
                                    <InterfaceCard
                                        key={iface.index}
                                        iface={iface}
                                        metadata={metadata[iface.name]}
                                        dhcpConfig={dhcpConfigs[iface.name]}
                                        onToggle={handleToggleInterface}
                                        onConfigureIP={openIPModal}
                                        onConfigureDHCP={openDHCPModal}
                                        onSetLabel={openLabelModal}
                                        onDelete={handleDeleteVLAN}
                                    />
                                ))}
                            </div>
                        </div>
                    )}

                    {/* Bridge Interfaces */}
                    {bridges.length > 0 && (
                        <div className="interface-section">
                            <h3 className="section-title">🔗 Bridge Interfaces</h3>
                            <div className="interface-grid">
                                {bridges.map((bridge) => (
                                    <div key={bridge.name} className={`interface-card glass-panel ${bridge.isUp ? 'active' : 'inactive'}`}>
                                        <div className="iface-header">
                                            <div className="iface-title">
                                                <Network size={20} className="icon" />
                                                <div>
                                                    <h3>{bridge.name}</h3>
                                                    {metadata[bridge.name]?.label && (
                                                        <span className={`interface-label ${getSwatchClass(metadata[bridge.name].color)}`}>
                                                            {metadata[bridge.name].label}
                                                        </span>
                                                    )}
                                                </div>
                                            </div>
                                            <div className={`badge ${bridge.isUp ? 'badge-success' : 'badge-neutral'}`}>
                                                {bridge.isUp ? 'UP' : 'DOWN'}
                                            </div>
                                        </div>

                                        <div className="iface-details">
                                            {metadata[bridge.name]?.description && (
                                                <div className="detail-row">
                                                    <span className="label">Description</span>
                                                    <span className="value">{metadata[bridge.name].description}</span>
                                                </div>
                                            )}
                                            <div className="detail-row">
                                                <span className="label">Members</span>
                                                <div className="ip-list">
                                                    {bridge.members && bridge.members.length > 0 ? (
                                                        bridge.members.map((member, idx) => (
                                                            <span key={idx} className="ip-tag">
                                                                {member}
                                                                <button
                                                                    onClick={() => handleRemoveBridgeMember(bridge.name, member)}
                                                                    className="remove-tag-btn"
                                                                    title="Remove member"
                                                                >
                                                                    ×
                                                                </button>
                                                            </span>
                                                        ))
                                                    ) : (
                                                        <span className="no-ip">No members</span>
                                                    )}
                                                </div>
                                            </div>
                                            <div className="detail-row">
                                                <span className="label">MTU</span>
                                                <span className="value">{bridge.mtu}</span>
                                            </div>
                                            <div className="detail-row">
                                                <span className="label">STP</span>
                                                <span className={`value ${bridge.stp ? 'text-success' : 'text-muted'}`}>
                                                    {bridge.stp ? '✓ Enabled' : 'Disabled'}
                                                </span>
                                            </div>
                                            <div className="detail-row ip-row">
                                                <span className="label">IP Addresses</span>
                                                <div className="ip-list">
                                                    {bridge.ipAddresses && bridge.ipAddresses.length > 0 ? (
                                                        bridge.ipAddresses.map((ip, idx) => (
                                                            <span key={idx} className="ip-tag">{ip}</span>
                                                        ))
                                                    ) : (
                                                        <span className="no-ip">No IP Assigned</span>
                                                    )}
                                                </div>
                                            </div>
                                        </div>

                                        <div className="iface-actions">
                                            <button
                                                type="button"
                                                className="btn btn-sm btn-secondary"
                                                onClick={() => openLabelModal(bridge.name)}
                                                title="Set Label"
                                            >
                                                <Settings size={16} />
                                                Label
                                            </button>
                                            <button
                                                type="button"
                                                className="btn btn-sm btn-secondary"
                                                onClick={() => openIPModal(bridge.name)}
                                                title="Configure IP"
                                            >
                                                <Settings size={16} />
                                                IP
                                            </button>
                                            <button
                                                type="button"
                                                className={`btn btn-sm btn-secondary ${dhcpConfigs[bridge.name]?.enabled ? 'active-dhcp' : ''}`}
                                                onClick={() => openDHCPModal(bridge.name)}
                                                title="Configure DHCP"
                                            >
                                                <Network size={16} />
                                                DHCP
                                                {dhcpConfigs[bridge.name]?.enabled && <span className="status-dot"></span>}
                                            </button>
                                            <button
                                                type="button"
                                                className="btn btn-sm btn-outline-danger"
                                                onClick={() => handleDeleteBridge(bridge.name)}
                                                title="Delete Bridge"
                                            >
                                                <Trash2 size={16} />
                                                Delete
                                            </button>
                                        </div>
                                    </div>
                                ))}
                            </div>
                        </div>
                    )}
                </>
            )}

            <InterfaceModals
                showVLANModal={showVLANModal}
                setShowVLANModal={setShowVLANModal}
                vlanForm={vlanForm}
                setVlanForm={setVlanForm}
                physicalInterfaces={physicalInterfaces}
                handleCreateVLAN={handleCreateVLAN}
                showBridgeModal={showBridgeModal}
                setShowBridgeModal={setShowBridgeModal}
                bridgeForm={bridgeForm}
                setBridgeForm={setBridgeForm}
                metadata={metadata}
                toggleBridgeMember={toggleBridgeMember}
                handleCreateBridge={handleCreateBridge}
                showIPModal={showIPModal}
                setShowIPModal={setShowIPModal}
                ipForm={ipForm}
                setIpForm={setIpForm}
                raForm={raForm}
                setRaForm={setRaForm}
                handleConfigureIP={handleConfigureIP}
                handleConfigureIPv6={handleConfigureIPv6}
                handleApplyRA={handleApplyRA}
                showLabelModal={showLabelModal}
                setShowLabelModal={setShowLabelModal}
                labelForm={labelForm}
                setLabelForm={setLabelForm}
                labelOptions={labelOptions}
                handleSetLabel={handleSetLabel}
                showDHCPModal={showDHCPModal}
                setShowDHCPModal={setShowDHCPModal}
                dhcpForm={dhcpForm}
                setDhcpForm={setDhcpForm}
                handleSetDhcpConfig={handleSetDhcpConfig}
                showLeasesModal={showLeasesModal}
                setShowLeasesModal={setShowLeasesModal}
                leases={leases}
                fetchLeases={fetchLeases}
            />
        </div>
    );
};

export default Interfaces;
