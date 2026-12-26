import React, { useState } from 'react';
import Card from '../components/dashboard/Card';
import { Cpu, HardDrive, Wifi, Activity, ArrowUp, ArrowDown } from 'lucide-react';
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import './Dashboard.css';
import { API_ENDPOINTS, authFetch } from '../apiConfig';
import { usePolling } from '../hooks/usePolling';
import { formatBytes, getSeverityLabel } from '../utils/format';

const Dashboard = () => {
    const [systemStatus, setSystemStatus] = useState(null);
    const [trafficHistory, setTrafficHistory] = useState([]);
    const [securityAlerts, setSecurityAlerts] = useState([]);
    const [topDevices, setTopDevices] = useState([]);
    const [loading, setLoading] = useState(true);

    const fetchStatus = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.STATUS);
            if (res.ok) {
                const data = await res.json();
                setSystemStatus(data);
            }
        } catch (err) {
            console.error("Failed to fetch system status", err);
        }
    };

    const fetchTrafficHistory = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.TRAFFIC_HISTORY);
            if (res.ok) {
                const data = await res.json();
                if (Array.isArray(data)) {
                    const mapped = data.map(pt => ({
                        ...pt,
                        rx_bps: pt.rx_rate || pt.rx_bps || 0,
                        tx_bps: pt.tx_rate || pt.tx_bps || 0,
                        timestamp: pt.timestamp * 1000
                    }));
                    setTrafficHistory(mapped);
                } else {
                    setTrafficHistory([]);
                }
            }
        } catch (err) {
            console.error("Failed to fetch traffic history", err);
        } finally {
            setLoading(false);
        }
    };

    const fetchSecurityAlerts = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.SECURITY_ALERTS);
            if (res.ok) {
                const data = await res.json();
                setSecurityAlerts(data || []);
            }
        } catch (err) {
            console.error("Failed to fetch security alerts", err);
        }
    };

    const fetchTopDevices = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.TRAFFIC_DEVICES);
            if (res.ok) {
                const data = await res.json();
                if (data && Array.isArray(data)) {
                    const sorted = [...data]
                        .sort((a, b) => (b.rx_rate - a.rx_rate) || ((b.total_today || 0) - (a.total_today || 0)))
                        .slice(0, 5);
                    setTopDevices(sorted);
                }
            }
        } catch (err) {
            console.error("Failed to fetch top devices", err);
        }
    };

    usePolling(fetchStatus, 10000);
    usePolling(fetchTrafficHistory, 2000);
    usePolling(fetchSecurityAlerts, 30000);
    usePolling(fetchTopDevices, 5000);

    const formatMemory = (kb) => {
        if (!kb) return "0 GB";
        return (kb / (1024 * 1024)).toFixed(2) + " GB";
    };

    const formatBandwidth = (bytesPerSec) => `${formatBytes(bytesPerSec || 0)}/s`;

    const getSeverityClass = (severity) => {
        switch (severity) {
            case 1: return 'high';
            case 2: return 'medium';
            case 3: return 'low';
            default: return 'info';
        }
    };

    const currentTraffic = trafficHistory.length > 0 ? trafficHistory[trafficHistory.length - 1] : { rx_bps: 0, tx_bps: 0 };

    return (
        <div className="dashboard-container">
            <div className="dashboard-grid">
                <Card
                    title="CPU Load"
                    value={loading ? "..." : (systemStatus?.cpu_usage?.toFixed(2) || "0.00")}
                    subtext="System Load Average"
                    icon={Cpu}
                />
                <Card
                    title="Memory"
                    value={loading ? "..." : formatMemory(systemStatus?.memory_used)}
                    subtext={`of ${formatMemory(systemStatus?.memory_total)} Total`}
                    icon={HardDrive}
                />
                <Card
                    title="Real-time RX"
                    value={loading ? "..." : formatBandwidth(currentTraffic.rx_bps)}
                    subtext="Incoming Aggregate"
                    icon={ArrowDown}
                />
                <Card
                    title="Real-time TX"
                    value={loading ? "..." : formatBandwidth(currentTraffic.tx_bps)}
                    subtext="Outgoing Aggregate"
                    icon={ArrowUp}
                />
            </div>

            {/* Live Throughput Chart */}
            <div className="chart-section glass-panel">
                <div className="chart-header">
                    <div className="title-group">
                        <Activity className="text-secondary" size={20} />
                        <h3>Live Network Throughput</h3>
                    </div>
                    <div className="chart-legend">
                        <div className="legend-item"><span className="dashboard-dot rx"></span> Download</div>
                        <div className="legend-item"><span className="dashboard-dot tx"></span> Upload</div>
                    </div>
                </div>
                <div className="chart-wrapper">
                    {trafficHistory.length > 0 ? (
                        <ResponsiveContainer width="100%" height={300}>
                            <AreaChart data={trafficHistory}>
                                <defs>
                                    <linearGradient id="colorRx" x1="0" y1="0" x2="0" y2="1">
                                        <stop offset="5%" stopColor="var(--primary)" stopOpacity={0.3} />
                                        <stop offset="95%" stopColor="var(--primary)" stopOpacity={0} />
                                    </linearGradient>
                                    <linearGradient id="colorTx" x1="0" y1="0" x2="0" y2="1">
                                        <stop offset="5%" stopColor="var(--secondary)" stopOpacity={0.3} />
                                        <stop offset="95%" stopColor="var(--secondary)" stopOpacity={0} />
                                    </linearGradient>
                                </defs>
                                <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
                                <XAxis
                                    dataKey="timestamp"
                                    hide={true}
                                />
                                <YAxis
                                    tickFormatter={(val) => formatBandwidth(val).split(' ')[0]}
                                    stroke="var(--text-muted)"
                                    fontSize={12}
                                    axisLine={false}
                                    tickLine={false}
                                />
                                <Tooltip
                                    contentStyle={{ backgroundColor: 'var(--bg-panel)', border: '1px solid var(--glass-border)', borderRadius: '8px' }}
                                    itemStyle={{ fontSize: '12px' }}
                                    formatter={(val) => formatBandwidth(val)}
                                    labelStyle={{ display: 'none' }}
                                />
                                <Area
                                    type="monotone"
                                    dataKey="rx_bps"
                                    stroke="var(--primary)"
                                    fillOpacity={1}
                                    fill="url(#colorRx)"
                                    strokeWidth={2}
                                    isAnimationActive={false}
                                />
                                <Area
                                    type="monotone"
                                    dataKey="tx_bps"
                                    stroke="var(--secondary)"
                                    fillOpacity={1}
                                    fill="url(#colorTx)"
                                    strokeWidth={2}
                                    isAnimationActive={false}
                                />
                            </AreaChart>
                        </ResponsiveContainer>
                    ) : (
                        <div className="dashboard-chart-empty">
                            Waiting for traffic data...
                        </div>
                    )}
                </div>
            </div>

            <div className="dashboard-sections">
                <div className="section-panel glass-panel">
                    <h3>System Information</h3>
                    <div className="panel-content">
                        <div className="info-row">
                            <span className="label">Hostname:</span>
                            <span className="value">{systemStatus?.hostname || 'Unknown'}</span>
                        </div>
                        <div className="info-row">
                            <span className="label">OS Version:</span>
                            <span className="value">{systemStatus?.os || 'Loading...'}</span>
                        </div>
                        <div className="info-row">
                            <span className="label">Uptime:</span>
                            <span className="value">{systemStatus?.uptime || 'Loading...'}</span>
                        </div>
                    </div>
                </div>

                <div className="section-panel glass-panel">
                    <h3>Top Bandwidth Users</h3>
                    <div className="panel-content">
                        {topDevices.length === 0 ? (
                            <div className="empty-state">No device data yet</div>
                        ) : (
                            <table className="dashboard-mini-table">
                                <tbody>
                                    {topDevices.map((d, i) => (
                                        <tr key={i}>
                                            <td>{d.hostname || d.ip}</td>
                                            <td className="text-right">{formatBandwidth(d.rx_rate)}</td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        )}
                        <a href="/device-traffic" className="view-all-link">View All Devices →</a>
                    </div>
                </div>

                <div className="section-panel glass-panel">
                    <h3>Recent Security Threats</h3>
                    <div className="panel-content">
                        {securityAlerts.length === 0 ? (
                            <div className="empty-state">No active threats detected</div>
                        ) : (
                            <div className="mini-alert-list">
                                {securityAlerts.slice(0, 5).map((alert, idx) => (
                                    <div key={idx} className={`mini-alert-item ${getSeverityClass(alert.severity)}`}>
                                        <div className="alert-meta">
                                            <span className="alert-time">{new Date(alert.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
                                            <span className={`alert-badge ${getSeverityClass(alert.severity)}`}>{getSeverityLabel(alert.severity)}</span>
                                        </div>
                                        <div className="alert-body">
                                            <strong>{alert.signature}</strong>
                                            <span>From: {alert.src_ip}</span>
                                        </div>
                                    </div>
                                ))}
                            </div>
                        )}
                        <a href="/security" className="view-all-link">View Full Security Monitor →</a>
                    </div>
                </div>
            </div>
        </div>
    );
};

export default Dashboard;
