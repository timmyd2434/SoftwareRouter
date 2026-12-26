import React from 'react';
import { Network, Settings, Power, Trash2 } from 'lucide-react';
import { getSwatchClass } from './swatch';

// Interface Card Component
const InterfaceCard = ({ iface, metadata, dhcpConfig, onToggle, onConfigureIP, onConfigureDHCP, onSetLabel, onDelete }) => {
    return (
        <div className={`interface-card glass-panel ${iface.is_up ? 'active' : 'inactive'}`}>
            <div className="iface-header">
                <div className="iface-title">
                    <Network size={20} className="icon" />
                    <div>
                        <h3>{iface.name}</h3>
                        {metadata?.label && (
                            <span className={`interface-label ${getSwatchClass(metadata.color)}`}>
                                {metadata.label}
                            </span>
                        )}
                    </div>
                </div>
                <div className={`badge ${iface.is_up ? 'badge-success' : 'badge-neutral'}`}>
                    {iface.is_up ? 'UP' : 'DOWN'}
                </div>
            </div>

            <div className="iface-details">
                {metadata?.description && (
                    <div className="detail-row">
                        <span className="label">Description</span>
                        <span className="value">{metadata.description}</span>
                    </div>
                )}
                <div className="detail-row">
                    <span className="label">MAC Address</span>
                    <span className="value">{iface.mac || 'N/A'}</span>
                </div>
                <div className="detail-row">
                    <span className="label">MTU</span>
                    <span className="value">{iface.mtu}</span>
                </div>
                <div className="detail-row ip-row">
                    <span className="label">IP Addresses</span>
                    <div className="ip-list">
                        {iface.ip_addresses && iface.ip_addresses.length > 0 ? (
                            iface.ip_addresses.map((ip, idx) => (
                                <span key={idx} className="ip-tag">{ip}</span>
                            ))
                        ) : (
                            <span className="no-ip">No IP Assigned</span>
                        )}
                    </div>
                </div>
                {iface.ipv6_addresses && iface.ipv6_addresses.length > 0 && (
                    <div className="detail-row ip-row">
                        <span className="label">IPv6 Addresses</span>
                        <div className="ip-list">
                            {iface.ipv6_addresses.map((ip, idx) => (
                                <span key={idx} className="ip-tag ip-tag-v6">{ip}</span>
                            ))}
                        </div>
                    </div>
                )}
            </div>

            <div className="iface-actions">
                <button
                    type="button"
                    className="btn btn-sm btn-secondary"
                    onClick={() => onSetLabel(iface.name)}
                    title="Set Label"
                >
                    <Settings size={16} />
                    Label
                </button>
                <button
                    type="button"
                    className="btn btn-sm btn-secondary"
                    onClick={() => onConfigureIP(iface.name)}
                    title="Configure IP"
                >
                    <Settings size={16} />
                    IP
                </button>
                <button
                    type="button"
                    className={`btn btn-sm btn-secondary ${dhcpConfig?.enabled || dhcpConfig?.enabledIPv6 ? 'active-dhcp' : ''}`}
                    onClick={() => onConfigureDHCP(iface.name)}
                    title="Configure DHCP"
                >
                    <Network size={16} />
                    DHCP
                    {(dhcpConfig?.enabled || dhcpConfig?.enabledIPv6) && <span className="status-dot"></span>}
                </button>
                <button
                    type="button"
                    className={`btn btn-sm ${iface.is_up ? 'btn-outline-danger' : 'btn-success'}`}
                    onClick={() => onToggle(iface.name, iface.is_up)}
                    title={iface.is_up ? 'Bring Down' : 'Bring Up'}
                >
                    <Power size={16} />
                    {iface.is_up ? 'Down' : 'Up'}
                </button>
                {onDelete && (
                    <button
                        type="button"
                        className="btn-icon bordered danger"
                        onClick={() => onDelete(iface.name)}
                        title="Delete VLAN"
                    >
                        <Trash2 size={16} />
                    </button>
                )}
            </div>
        </div>
    );
};


export default InterfaceCard;
