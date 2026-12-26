import React, { useState, useEffect } from 'react';
import { Trash2, CheckCircle, AlertCircle, Loader2 } from 'lucide-react';
import { API_ENDPOINTS, authFetch } from '../../apiConfig';
import ConfirmModal from '../../components/ConfirmModal';

// Session Management Component
const SessionManagement = () => {
    const [sessions, setSessions] = useState([]);
    const [loading, setLoading] = useState(true);
    const [showRevokeModal, setShowRevokeModal] = useState(false);
    const [sessionToRevoke, setSessionToRevoke] = useState(null);
    const [message, setMessage] = useState({ type: '', text: '' });

    const fetchSessions = async () => {
        try {
            setLoading(true);
            const res = await authFetch(API_ENDPOINTS.SESSIONS);
            if (res.ok) {
                const data = await res.json();
                setSessions(data || []);
            }
        } catch (err) {
            console.error('Failed to fetch sessions', err);
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        fetchSessions();
    }, []);

    const handleRevokeSession = async () => {
        if (!sessionToRevoke) return;

        try {
            const sessionId = sessionToRevoke.id;
            if (!sessionId) {
                setMessage({ type: 'error', text: 'Invalid session ID' });
                return;
            }

            const res = await authFetch(`${API_ENDPOINTS.SESSIONS}?id=${encodeURIComponent(sessionId)}`, {
                method: 'DELETE'
            });

            if (res.ok) {
                setMessage({ type: 'success', text: 'Session revoked successfully' });
                fetchSessions();
            } else {
                setMessage({ type: 'error', text: 'Failed to revoke session' });
            }
        } catch {
            setMessage({ type: 'error', text: 'Network error revoking session' });
        } finally {
            setShowRevokeModal(false);
            setSessionToRevoke(null);
        }
    };

    if (loading) {
        return <div className="loading-sm"><Loader2 className="spin" /> Loading sessions...</div>;
    }

    return (
        <div className="session-section">
            {message.text && (
                <div className={`alert ${message.type === 'success' ? 'alert-success' : message.type === 'error' ? 'alert-danger' : 'alert-info'}`}>
                    {message.type === 'success' ? <CheckCircle size={16} /> : <AlertCircle size={16} />}
                    {message.text}
                </div>
            )}

            {sessions.length === 0 ? (
                <div className="empty-state-sm">No active sessions</div>
            ) : (
                <div className="table-container">
                <table className="data-table">
                    <thead>
                        <tr>
                            <th>IP Address</th>
                            <th>Last Used</th>
                            <th>Expires</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        {sessions.map((session, idx) => (
                            <tr key={idx} className={session.is_current ? 'current-session' : ''}>
                                <td>
                                    {session.ip_address}
                                    {session.is_current && <span className="badge badge-info ml-2">Current</span>}
                                </td>
                                <td>{new Date(session.last_used).toLocaleString()}</td>
                                <td>{new Date(session.expires_at).toLocaleString()}</td>
                                <td>
                                    {!session.is_current && (
                                        <button
                                            type="button"
                                            onClick={() => {
                                                setSessionToRevoke(session);
                                                setShowRevokeModal(true);
                                            }}
                                            className="btn btn-sm btn-outline-danger"
                                        >
                                            Revoke
                                        </button>
                                    )}
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
                </div>
            )}

            <ConfirmModal
                isOpen={showRevokeModal}
                title="Revoke Session"
                message="Are you sure you want to revoke this session? The user will be logged out."
                onConfirm={handleRevokeSession}
                onCancel={() => {
                    setShowRevokeModal(false);
                    setSessionToRevoke(null);
                }}
                confirmText="Revoke"
                danger={true}
            />
        </div>
    );
};


export default SessionManagement;
