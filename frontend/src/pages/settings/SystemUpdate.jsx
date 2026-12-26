import React, { useState, useEffect } from 'react';
import { GitBranch, RefreshCw, Download, CheckCircle, AlertCircle, Loader2 } from 'lucide-react';
import { API_ENDPOINTS, authFetch } from '../../apiConfig';
import ConfirmModal from '../../components/ConfirmModal';

// System Update Component
const SystemUpdate = () => {
    const [selectedBranch, setSelectedBranch] = useState('Dev');
    const [status, setStatus] = useState(null);
    const [checking, setChecking] = useState(false);
    const [updating, setUpdating] = useState(false);
    const [showUpdateModal, setShowUpdateModal] = useState(false);
    const [message, setMessage] = useState({ type: '', text: '' });

    const fetchStatus = async (branch = selectedBranch) => {
        try {
            setChecking(true);
            setMessage({ type: '', text: '' });
            const res = await authFetch(`${API_ENDPOINTS.UPDATE_STATUS}?branch=${branch}`);
            if (res.ok) {
                const data = await res.json();
                setStatus(data);
            } else {
                setMessage({ type: 'error', text: 'Failed to fetch update status' });
            }
        } catch (err) {
            console.error('Error fetching update status:', err);
            setMessage({ type: 'error', text: 'Network error checking update status' });
        } finally {
            setChecking(false);
        }
    };

    useEffect(() => {
        fetchStatus(selectedBranch);
    }, [selectedBranch]);

    const handleApplyUpdate = async () => {
        try {
            setUpdating(true);
            setShowUpdateModal(false);
            setMessage({ type: 'info', text: 'Initiating system update... The service will rebuild and restart.' });

            // Always force rebuild so update.sh compiles the new binary even when
            // git already has the latest commits pulled (e.g. the fetch happened
            // earlier but the binary was never rebuilt).
            const force = true;
            const res = await authFetch(API_ENDPOINTS.UPDATE_APPLY, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ branch: selectedBranch, force: force })
            });

            if (res.ok) {
                setMessage({ type: 'info', text: 'Update in progress... Waiting for service to complete build and restart.' });

                // Snapshot the commit hash BEFORE the update starts so we can
                // detect when the service has restarted with the new binary.
                const commitBefore = status ? status.current_commit : null;

                // Poll every 4s for up to 120s (30 attempts).
                // The service stops and rebuilds during the update, so the first
                // few polls may fail (connection refused) — that's expected.
                let attempts = 0;
                const interval = setInterval(async () => {
                    attempts++;
                    try {
                        const statusRes = await authFetch(`${API_ENDPOINTS.UPDATE_STATUS}?branch=${selectedBranch}`);
                        if (statusRes.ok) {
                            const data = await statusRes.json();
                            // Only declare success once the running commit has changed,
                            // or after 3 successful polls post-restart (handles force rebuild
                            // where the commit hash stays the same).
                            const commitChanged = commitBefore && data.current_commit !== commitBefore;
                            const noUpdateNeeded = !commitBefore; // unknown baseline
                            if (commitChanged || noUpdateNeeded || attempts >= 25) {
                                setStatus(data);
                                clearInterval(interval);
                                setUpdating(false);
                                setMessage({ type: 'success', text: `✓ Update complete! Running commit ${data.current_commit}.` });
                            }
                            // else: commit hasn't changed yet — service may still be rebuilding
                        }
                    } catch {
                        // Service is restarting — keep polling
                    }

                    if (attempts >= 30) {
                        clearInterval(interval);
                        setUpdating(false);
                        setMessage({ type: 'info', text: 'Update triggered. Refresh the page to confirm the new version is running.' });
                    }
                }, 4000);
            } else {
                setMessage({ type: 'error', text: 'Failed to trigger update process' });
                setUpdating(false);
            }
        } catch (err) {
            console.error('Error applying update:', err);
            setMessage({ type: 'error', text: 'Network error triggering update' });
            setUpdating(false);
        }
    };

    return (
        <div className="update-section">
            {message.text && (
                <div className={`alert ${message.type === 'success' ? 'alert-success' : message.type === 'error' ? 'alert-danger' : 'alert-info'}`}>
                    {message.type === 'success' ? <CheckCircle size={16} /> : message.type === 'error' ? <AlertCircle size={16} /> : <Loader2 size={16} className="spin" />}
                    {message.text}
                </div>
            )}

            <div className="update-branch-selector">
                <label className="input-label">Target Branch</label>
                <div className="branch-options">
                    <button
                        type="button"
                        className={`branch-btn ${selectedBranch === 'main' ? 'active' : ''}`}
                        onClick={() => setSelectedBranch('main')}
                    >
                        <GitBranch size={16} />
                        Main (Stable)
                    </button>
                    <button
                        type="button"
                        className={`branch-btn ${selectedBranch === 'Dev' ? 'active' : ''}`}
                        onClick={() => setSelectedBranch('Dev')}
                    >
                        <GitBranch size={16} />
                        Dev (Development)
                    </button>
                </div>
            </div>

            {status && (
                <div className="update-status-info">
                    <div className="status-row">
                        <span>Current Branch:</span>
                        <strong>{status.current_branch}</strong>
                    </div>
                    <div className="status-row">
                        <span>Installed Commit:</span>
                        <code className="commit-hash">{status.current_commit}</code>
                    </div>
                    <div className="status-row">
                        <span>Latest Commit on {selectedBranch}:</span>
                        <code className="commit-hash">{status.latest_commit}</code>
                    </div>
                    <div className="status-row">
                        <span>Status:</span>
                        {status.update_available ? (
                            <span className="badge badge-warning">{status.behind_count} commit(s) behind</span>
                        ) : (
                            <span className="badge badge-success">Up to date</span>
                        )}
                    </div>
                    {status.last_checked && (
                        <span className="form-hint">Last checked: {new Date(status.last_checked).toLocaleTimeString()}</span>
                    )}
                </div>
            )}

            <div className="update-actions">
                <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => fetchStatus(selectedBranch)}
                    disabled={checking || updating}
                >
                    <RefreshCw size={16} className={checking ? 'spin' : ''} />
                    Check for Updates
                </button>
                <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => setShowUpdateModal(true)}
                    disabled={checking || updating}
                >
                    {updating ? <Loader2 size={16} className="spin" /> : <Download size={16} />}
                    {status && status.update_available ? 'Update Software' : 'Rebuild / Force Update'}
                </button>
            </div>

            <ConfirmModal
                isOpen={showUpdateModal}
                title={`Update SoftRouter (${selectedBranch} branch)`}
                message={`Are you sure you want to update SoftRouter using branch "${selectedBranch}"? The system will back up configs, pull the latest code, rebuild the application, and restart services.`}
                onConfirm={handleApplyUpdate}
                onCancel={() => setShowUpdateModal(false)}
                confirmText="Update Now"
                danger={false}
            />
        </div>
    );
};


export default SystemUpdate;
