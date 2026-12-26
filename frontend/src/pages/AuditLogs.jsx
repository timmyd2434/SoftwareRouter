import React, { useState, useEffect } from 'react';
import { API_ENDPOINTS, authFetch } from '../apiConfig';
import './AuditLogs.css';

const AuditLogs = () => {
    const [logs, setLogs] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState(null);

    // Filters
    const [startDate, setStartDate] = useState('');
    const [endDate, setEndDate] = useState('');
    const [actionFilter, setActionFilter] = useState('');
    const [userFilter, setUserFilter] = useState('');
    const [limit, setLimit] = useState(50);

    const fetchLogs = async () => {
        try {
            setLoading(true);
            setError(null);

            const params = new URLSearchParams();
            if (startDate) params.append('start', new Date(startDate).toISOString());
            if (endDate) params.append('end', new Date(endDate).toISOString());
            if (actionFilter) params.append('action', actionFilter);
            if (userFilter) params.append('user', userFilter);
            params.append('limit', limit);

            const response = await authFetch(`${API_ENDPOINTS.AUDIT_LOGS}?${params.toString()}`);
            const data = await response.json();

            setLogs(Array.isArray(data) ? data : []);
        } catch (err) {
            setError('Failed to load audit logs');
            console.error('Error fetching logs:', err);
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        fetchLogs();
    // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    const handleSearch = (e) => {
        e.preventDefault();
        fetchLogs();
    };

    const handleReset = () => {
        setStartDate('');
        setEndDate('');
        setActionFilter('');
        setUserFilter('');
        setLimit(50);
        setTimeout(() => fetchLogs(), 100);
    };

    const formatTimestamp = (timestamp) => {
        return new Date(timestamp).toLocaleString();
    };

    const formatDetails = (details) => {
        if (!details) return '—';
        try {
            const parsed = JSON.parse(details);
            if (parsed && typeof parsed === 'object') {
                if (parsed.error) return parsed.error;
                return Object.entries(parsed)
                    .map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : v}`)
                    .join(', ');
            }
        } catch {
            // Not JSON, display raw string
        }
        return details;
    };

    const getActionBadgeClass = (action) => {
        if (action.startsWith('auth.')) return 'badge-info';
        if (action.startsWith('firewall.')) return 'badge-warning';
        if (action.startsWith('session.')) return 'badge-session';
        if (action.startsWith('backup.')) return 'badge-success';
        return 'badge-neutral';
    };

    return (
        <div className="audit-logs-container">
            <div className="section-header">
                <div>
                    <h2>Audit Logs</h2>
                    <span className="subtitle">
                        View and filter all security-sensitive operations
                    </span>
                </div>
            </div>

            {/* Filters */}
            <div className="filters-card glass-panel">
                <form onSubmit={handleSearch}>
                    <div className="filters-grid">
                        <div className="form-group">
                            <label>Start Date</label>
                            <input
                                className="form-input"
                                type="datetime-local"
                                value={startDate}
                                onChange={(e) => setStartDate(e.target.value)}
                            />
                        </div>

                        <div className="form-group">
                            <label>End Date</label>
                            <input
                                className="form-input"
                                type="datetime-local"
                                value={endDate}
                                onChange={(e) => setEndDate(e.target.value)}
                            />
                        </div>

                        <div className="form-group">
                            <label>Action</label>
                            <input
                                className="form-input"
                                type="text"
                                placeholder="e.g., firewall.add"
                                value={actionFilter}
                                onChange={(e) => setActionFilter(e.target.value)}
                            />
                        </div>

                        <div className="form-group">
                            <label>User</label>
                            <input
                                className="form-input"
                                type="text"
                                placeholder="e.g., admin"
                                value={userFilter}
                                onChange={(e) => setUserFilter(e.target.value)}
                            />
                        </div>

                        <div className="form-group">
                            <label>Limit</label>
                            <select className="form-select" value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
                                <option value={25}>25</option>
                                <option value={50}>50</option>
                                <option value={100}>100</option>
                                <option value={250}>250</option>
                            </select>
                        </div>
                    </div>

                    <div className="filter-actions">
                        <button type="button" onClick={handleReset} className="btn btn-secondary">
                            Reset Filters
                        </button>
                        <button type="submit" className="btn btn-primary">
                            Apply Filters
                        </button>
                    </div>
                </form>
            </div>

            {/* Logs Table */}
            <div className="logs-card glass-panel">
                {loading && <div className="loading-state">Loading audit logs...</div>}

                {error && <div className="alert alert-danger">{error}</div>}

                {!loading && !error && logs.length === 0 && (
                    <div className="empty-state">
                        No audit logs found. Try adjusting your filters.
                    </div>
                )}

                {!loading && !error && logs.length > 0 && (
                    <>
                        <div className="logs-count">
                            Showing {logs.length} log{logs.length !== 1 ? 's' : ''}
                        </div>

                        <div className="logs-table-container table-container">
                            <table className="data-table table-sticky logs-table">
                                <thead>
                                    <tr>
                                        <th>Timestamp</th>
                                        <th>User</th>
                                        <th>Action</th>
                                        <th>Resource</th>
                                        <th>Details</th>
                                        <th>IP Address</th>
                                        <th>Status</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {logs.map((log) => {
                                        const formattedDetails = formatDetails(log.details);
                                        return (
                                            <tr key={log.id}>
                                                <td className="timestamp">{formatTimestamp(log.timestamp)}</td>
                                                <td className="user">{log.user}</td>
                                                <td>
                                                    <span className={`badge ${getActionBadgeClass(log.action)}`}>
                                                        {log.action}
                                                    </span>
                                                </td>
                                                <td className="resource">{log.resource}</td>
                                                <td className="details" title={log.details || ''}>
                                                    {formattedDetails}
                                                </td>
                                                <td className="ip">{log.ip_address}</td>
                                                <td>
                                                    <span className={`badge ${log.success ? 'badge-success' : 'badge-danger'}`}>
                                                        {log.success ? 'Success' : 'Failure'}
                                                    </span>
                                                </td>
                                            </tr>
                                        );
                                    })}
                                </tbody>
                            </table>
                        </div>
                    </>
                )}
            </div>
        </div>
    );
};

export default AuditLogs;
