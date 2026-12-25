import React, { useState, useEffect, useRef } from 'react';
import { Terminal, Activity, RefreshCw, Play, FileText, Gauge, ArrowDown, ArrowUp, Clock, Download, Radio } from 'lucide-react';
import './Diagnostics.css';
import { authFetch, API_BASE_URL } from '../apiConfig';

const Diagnostics = () => {
    const [activeTool, setActiveTool] = useState('ping');
    const [target, setTarget] = useState('');
    const [output, setOutput] = useState('');
    const [running, setRunning] = useState(false);

    // Logs & Live Stream
    const [logs, setLogs] = useState('');
    const [loadingLogs, setLoadingLogs] = useState(false);
    const [liveStreaming, setLiveStreaming] = useState(false);
    const [logSource, setLogSource] = useState('softrouter');
    const eventSourceRef = useRef(null);

    // Packet Capture
    const [interfaces, setInterfaces] = useState([]);
    const [pcapIface, setPcapIface] = useState('eth0');
    const [pcapCount, setPcapCount] = useState(100);
    const [pcapFilter, setPcapFilter] = useState('');
    const [capturing, setCapturing] = useState(false);
    const [pcapStatus, setPcapStatus] = useState('');

    // Speed Test
    const [speedTestRunning, setSpeedTestRunning] = useState(false);
    const [speedTestResult, setSpeedTestResult] = useState(null);
    const [speedTestHistory, setSpeedTestHistory] = useState([]);

    useEffect(() => {
        fetchLogs();
        fetchSpeedTestHistory();
        authFetch('/api/interfaces')
            .then(r => (r.ok ? r.json() : []))
            .then(data => {
                const list = Array.isArray(data) ? data : (data.interfaces || []);
                setInterfaces(list);
                if (list.length > 0 && list[0].name) setPcapIface(list[0].name);
            })
            .catch(() => {});
        return () => {
            if (eventSourceRef.current) {
                eventSourceRef.current.close();
            }
        };
    }, []);

    useEffect(() => {
        if (eventSourceRef.current) {
            eventSourceRef.current.close();
            eventSourceRef.current = null;
        }
        if (!liveStreaming) return;

        const es = new EventSource(`/api/system/logs/stream?source=${encodeURIComponent(logSource)}`, {
            withCredentials: true,
        });
        es.onmessage = (event) => {
            try {
                const data = JSON.parse(event.data);
                if (data.logs !== undefined) setLogs(data.logs);
            } catch {
                // ignore malformed SSE chunk
            }
        };
        es.onerror = () => {
            setLiveStreaming(false);
            es.close();
        };
        eventSourceRef.current = es;
        return () => es.close();
    }, [liveStreaming, logSource]);

    const handlePacketCapture = async () => {
        setCapturing(true);
        setPcapStatus('');
        try {
            const res = await authFetch('/api/diagnostics/tcpdump', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    interface: pcapIface,
                    count: Number(pcapCount) || 100,
                    filter: pcapFilter,
                }),
            });
            if (!res.ok) {
                const errData = await res.json().catch(() => ({}));
                setPcapStatus(errData.message || 'Packet capture failed.');
                return;
            }
            const blob = await res.blob();
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `capture-${pcapIface}.pcap`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            window.URL.revokeObjectURL(url);
            setPcapStatus(`Downloaded capture-${pcapIface}.pcap (${blob.size} bytes).`);
        } catch {
            setPcapStatus('Network error during packet capture.');
        } finally {
            setCapturing(false);
        }
    };

    const fetchLogs = async () => {
        setLoadingLogs(true);
        try {
            const res = await authFetch('/api/system/logs?lines=100');
            if (res.ok) {
                const data = await res.json();
                setLogs(data.output || 'No logs found.');
            }
        } catch {
            setLogs('Failed to fetch logs.');
        } finally {
            setLoadingLogs(false);
        }
    };

    const fetchSpeedTestHistory = async () => {
        try {
            const res = await authFetch(`${API_BASE_URL}/api/diagnostics/speedtest/history`);
            if (res.ok) {
                const data = await res.json();
                setSpeedTestHistory(data || []);
            }
        } catch (err) {
            console.error('Failed to fetch speed test history:', err);
        }
    };

    const runSpeedTest = async () => {
        setSpeedTestRunning(true);
        setSpeedTestResult(null);
        try {
            const res = await authFetch(`${API_BASE_URL}/api/diagnostics/speedtest`, {
                method: 'POST',
            });
            if (res.ok) {
                const data = await res.json();
                setSpeedTestResult(data);
                fetchSpeedTestHistory();
            }
        } catch (err) {
            setSpeedTestResult({ error: 'Failed to run speed test: ' + err.message });
        } finally {
            setSpeedTestRunning(false);
        }
    };

    const runTool = async () => {
        if (!target) return;
        setRunning(true);
        setOutput(`Running ${activeTool} to ${target}...\n`);

        try {
            const res = await authFetch(`/api/tools/${activeTool}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ target, count: 4 })
            });

            if (res.ok) {
                const data = await res.json();
                setOutput(prev => prev + (data.output || '') + (data.error ? `\nError: ${data.error}` : ''));
            } else {
                setOutput(prev => prev + `\nRequest failed: ${res.statusText}`);
            }
        } catch (err) {
            setOutput(prev => prev + `\nExecution error: ${err.message}`);
        } finally {
            setRunning(false);
        }
    };

    const handleKeyDown = (e) => {
        if (e.key === 'Enter') runTool();
    };

    const formatSpeed = (mbps) => {
        if (!mbps) return '—';
        return mbps >= 1000 ? `${(mbps / 1000).toFixed(2)} Gbps` : `${mbps.toFixed(1)} Mbps`;
    };

    return (
        <div className="diagnostics-container">
            <div className="page-header">
                <div className="title-area">
                    <Activity size={28} className="text-secondary" />
                    <div>
                        <h2>Diagnostics</h2>
                        <p className="subtitle">Network tools, speed test, and system logs</p>
                    </div>
                </div>
            </div>

            <div className="diag-grid">
                {/* Speed Test */}
                <div className="glass-panel speedtest-panel">
                    <div className="speedtest-header">
                        <h3><Gauge size={18} style={{ display: 'inline', marginRight: '8px' }} />WAN Speed Test</h3>
                        <button
                            type="button"
                            className="btn btn-primary"
                            onClick={runSpeedTest}
                            disabled={speedTestRunning}
                        >
                            {speedTestRunning ? (
                                <><RefreshCw size={16} className="spin" /> Testing...</>
                            ) : (
                                <><Play size={16} /> Run Test</>
                            )}
                        </button>
                    </div>

                    {speedTestRunning && (
                        <div className="speedtest-progress">
                            <div className="progress-bar">
                                <div className="progress-fill"></div>
                            </div>
                            <p>Running speed test — this may take 30-60 seconds...</p>
                        </div>
                    )}

                    {speedTestResult && !speedTestResult.error && (
                        <div className="speedtest-results">
                            <div className="speed-card download">
                                <ArrowDown size={20} />
                                <div className="speed-value">{formatSpeed(speedTestResult.download)}</div>
                                <div className="speed-label">Download</div>
                            </div>
                            <div className="speed-card upload">
                                <ArrowUp size={20} />
                                <div className="speed-value">{formatSpeed(speedTestResult.upload)}</div>
                                <div className="speed-label">Upload</div>
                            </div>
                            <div className="speed-card latency">
                                <Clock size={20} />
                                <div className="speed-value">{speedTestResult.ping?.toFixed(1) || '—'} ms</div>
                                <div className="speed-label">Latency</div>
                            </div>
                        </div>
                    )}

                    {speedTestResult && speedTestResult.error && (
                        <div className="alert alert-danger">{speedTestResult.error}</div>
                    )}

                    {speedTestResult && speedTestResult.server && (
                        <div className="speedtest-server">Server: {speedTestResult.server}</div>
                    )}

                    {speedTestHistory.length > 0 && (
                        <div className="speedtest-history table-container">
                            <h4>Recent Results</h4>
                            <table className="data-table">
                                <thead>
                                    <tr>
                                        <th>Time</th>
                                        <th>↓ Download</th>
                                        <th>↑ Upload</th>
                                        <th>Latency</th>
                                        <th>Server</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {speedTestHistory.slice().reverse().map((r, i) => (
                                        <tr key={i}>
                                            <td>{new Date(r.timestamp).toLocaleString()}</td>
                                            <td>{formatSpeed(r.download)}</td>
                                            <td>{formatSpeed(r.upload)}</td>
                                            <td>{r.ping?.toFixed(1)} ms</td>
                                            <td>{r.server || '—'}</td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    )}
                </div>

                {/* Network Tools */}
                <div className="glass-panel tools-panel">
                    <div className="tabs">
                        <button
                            type="button"
                            className={`tab-btn ${activeTool === 'ping' ? 'active' : ''}`}
                            onClick={() => setActiveTool('ping')}
                        >
                            Ping
                        </button>
                        <button
                            type="button"
                            className={`tab-btn ${activeTool === 'traceroute' ? 'active' : ''}`}
                            onClick={() => setActiveTool('traceroute')}
                        >
                            Traceroute
                        </button>
                    </div>

                    <div className="diag-input-group">
                        <div className="input-icon-wrapper" style={{ flex: 1 }}>
                            <Terminal size={18} className="input-icon" />
                            <input
                                type="text"
                                className="form-input"
                                placeholder={activeTool === 'ping' ? "Enter hostname or IP (e.g. 8.8.8.8)" : "Enter target for traceroute"}
                                value={target}
                                onChange={(e) => setTarget(e.target.value)}
                                onKeyDown={handleKeyDown}
                                disabled={running}
                            />
                        </div>
                        <button type="button" className="btn btn-primary" onClick={runTool} disabled={running || !target}>
                            {running ? <RefreshCw size={18} className="spin" /> : <Play size={18} />}
                            Run
                        </button>
                    </div>

                    <div className="console-output">
                        {output || "// Output will appear here..."}
                    </div>
                </div>

                {/* System Logs */}
                <div className="glass-panel logs-panel">
                    <div className="logs-controls">
                        <h3><FileText size={18} style={{ display: 'inline', marginRight: '8px' }} /> System Logs</h3>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                            <select
                                className="form-select"
                                style={{ padding: '4px 28px 4px 10px', fontSize: '0.82rem' }}
                                value={logSource}
                                onChange={(e) => setLogSource(e.target.value)}
                            >
                                <option value="softrouter">SoftRouter</option>
                                <option value="kernel">Kernel / Firewall</option>
                            </select>
                            <button
                                type="button"
                                className={`btn btn-sm ${liveStreaming ? 'btn-primary' : 'btn-secondary'}`}
                                onClick={() => setLiveStreaming(!liveStreaming)}
                                title="Toggle Live SSE Stream"
                            >
                                <Radio size={14} />
                                {liveStreaming ? 'Live' : 'Stream'}
                            </button>
                            <button type="button" className="btn-icon" onClick={fetchLogs} title="Refresh Logs">
                                <RefreshCw size={18} className={loadingLogs ? "spin" : ""} />
                            </button>
                        </div>
                    </div>
                    <div className="console-output">
                        {logs || "// No logs available"}
                    </div>
                </div>

                {/* Scoped Packet Capture */}
                <div className="glass-panel tool-panel" style={{ gridColumn: '1 / -1' }}>
                    <div className="logs-controls" style={{ marginBottom: '12px' }}>
                        <h3><Download size={18} style={{ display: 'inline', marginRight: '8px' }} /> Packet Capture (.pcap)</h3>
                    </div>
                    <div className="diag-input-group" style={{ flexWrap: 'wrap', gap: '10px' }}>
                        <select
                            className="form-select"
                            style={{ maxWidth: '180px' }}
                            value={pcapIface}
                            onChange={(e) => setPcapIface(e.target.value)}
                        >
                            {interfaces.length === 0 ? (
                                <option value="eth0">eth0</option>
                            ) : (
                                interfaces.map((iface) => (
                                    <option key={iface.name} value={iface.name}>
                                        {iface.name}
                                    </option>
                                ))
                            )}
                        </select>
                        <input
                            type="number"
                            className="form-input"
                            style={{ maxWidth: '140px' }}
                            min="1"
                            max="500"
                            value={pcapCount}
                            onChange={(e) => setPcapCount(e.target.value)}
                            placeholder="Packets (1-500)"
                        />
                        <input
                            type="text"
                            className="form-input"
                            style={{ flex: 1, minWidth: '220px' }}
                            value={pcapFilter}
                            onChange={(e) => setPcapFilter(e.target.value)}
                            placeholder="Optional filter: tcp, udp, icmp, arp, port 53, or host 192.168.1.10"
                        />
                        <button type="button" className="btn btn-primary" onClick={handlePacketCapture} disabled={capturing}>
                            {capturing ? <RefreshCw size={18} className="spin" /> : <Download size={18} />}
                            {capturing ? 'Capturing...' : 'Capture & Download'}
                        </button>
                    </div>
                    {pcapStatus && (
                        <div style={{ marginTop: '10px', fontSize: '0.85rem', color: 'var(--text-muted)' }}>
                            {pcapStatus}
                        </div>
                    )}
                </div>
            </div>
        </div>
    );
};

export default Diagnostics;
