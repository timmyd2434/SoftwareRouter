import React, { useState, useEffect } from 'react';
import { Cloud, Save, RotateCcw, Trash2, Download, CheckCircle, AlertCircle, Loader2 } from 'lucide-react';
import { API_ENDPOINTS, authFetch, readApiError } from '../../apiConfig';
import { useConfirm } from '../../components/FeedbackContext';
import Modal from '../../components/Modal';

const BackupRestore = () => {
    const [backups, setBackups] = useState([]);
    const [loading, setLoading] = useState(false);
    const [message, setMessage] = useState({ type: '', text: '' });
    
    // Modal & Password states
    const [showCreateModal, setShowCreateModal] = useState(false);
    const [createPassword, setCreatePassword] = useState('');
    
    const [showRestoreModal, setShowRestoreModal] = useState(false);
    const [restorePassword, setRestorePassword] = useState('');
    const [selectedFile, setSelectedFile] = useState(null);
    const [selectedLocalBackup, setSelectedLocalBackup] = useState(null);

    const fetchBackups = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.BACKUP_LIST);
            if (res.ok) {
                const data = await res.json();
                setBackups(data || []);
            }
        } catch (err) {
            console.error('Failed to fetch backups', err);
        }
    };

    useEffect(() => {
        fetchBackups();
    }, []);

    const handleCreateBackup = async (e) => {
        if (e) e.preventDefault();
        if (!createPassword) {
            setMessage({ type: 'error', text: 'Encryption password is required to create a backup' });
            return;
        }

        try {
            setLoading(true);
            setMessage({ type: '', text: '' });

            const res = await authFetch(API_ENDPOINTS.BACKUP_CREATE, {
                method: 'POST',
                body: JSON.stringify({ password: createPassword })
            });
            if (res.ok) {
                const blob = await res.blob();
                const url = window.URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `softrouter-backup-${new Date().toISOString().split('T')[0]}.enc`;
                document.body.appendChild(a);
                a.click();
                window.URL.revokeObjectURL(url);
                document.body.removeChild(a);

                setMessage({ type: 'success', text: 'Encrypted backup created and downloaded!' });
                setShowCreateModal(false);
                setCreatePassword('');
                fetchBackups();
            } else {
                setMessage({ type: 'error', text: await readApiError(res, 'Failed to create backup') });
            }
        } catch {
            setMessage({ type: 'error', text: 'Network error creating backup' });
        } finally {
            setLoading(false);
        }
    };

    const handleRestoreBackup = async (e) => {
        if (e) e.preventDefault();
        if (!selectedFile && !selectedLocalBackup) return;
        if (!restorePassword) {
            setMessage({ type: 'error', text: 'Decryption password is required to restore backup' });
            return;
        }

        try {
            setLoading(true);
            setMessage({ type: '', text: '' });

            let res;
            if (selectedLocalBackup) {
                res = await authFetch(API_ENDPOINTS.BACKUP_RESTORE_LOCAL, {
                    method: 'POST',
                    body: JSON.stringify({
                        filename: selectedLocalBackup.filename,
                        password: restorePassword
                    })
                });
            } else {
                const formData = new FormData();
                formData.append('file', selectedFile);
                formData.append('password', restorePassword);

                res = await authFetch(API_ENDPOINTS.BACKUP_RESTORE, {
                    method: 'POST',
                    body: formData,
                    headers: {} // Browser sets multipart boundary automatically
                });
            }

            if (res.ok) {
                setMessage({ type: 'success', text: 'Backup restored successfully! System config reloaded.' });
                setShowRestoreModal(false);
                setSelectedFile(null);
                setSelectedLocalBackup(null);
                setRestorePassword('');
            } else {
                setMessage({ type: 'error', text: await readApiError(res, 'Failed to restore backup') });
            }
        } catch {
            setMessage({ type: 'error', text: 'Network error restoring backup' });
        } finally {
            setLoading(false);
        }
    };

    const confirm = useConfirm();
    const handleDeleteBackup = async (filename) => {
        if (!(await confirm(`Delete backup "${filename}"? This cannot be undone.`))) return;
        try {
            setMessage({ type: '', text: '' });
            const res = await authFetch(`${API_ENDPOINTS.BACKUP_DELETE}?filename=${encodeURIComponent(filename)}`, {
                method: 'DELETE'
            });
            if (res.ok) {
                setMessage({ type: 'success', text: 'Backup deleted successfully' });
                fetchBackups();
            } else {
                setMessage({ type: 'error', text: 'Failed to delete backup' });
            }
        } catch {
            setMessage({ type: 'error', text: 'Network error' });
        }
    };

    return (
        <div className="backup-section">
            {message.text && (
                <div className={`alert ${message.type === 'success' ? 'alert-success' : message.type === 'error' ? 'alert-danger' : 'alert-info'}`}>
                    {message.type === 'success' ? <CheckCircle size={16} /> : <AlertCircle size={16} />}
                    {message.text}
                </div>
            )}

            <div className="backup-actions">
                <button type="button" onClick={() => { setCreatePassword(''); setShowCreateModal(true); }} className="btn btn-primary" disabled={loading}>
                    {loading ? <Loader2 size={18} className="spin" /> : <Save size={18} />}
                    Create Backup
                </button>

                <label className="btn btn-secondary file-upload-btn">
                    <input
                        type="file"
                        accept=".enc,.json"
                        onChange={(e) => {
                            if (e.target.files[0]) {
                                setSelectedFile(e.target.files[0]);
                                setSelectedLocalBackup(null);
                                setRestorePassword('');
                                setShowRestoreModal(true);
                            }
                        }}
                        className="hidden"
                    />
                    <Cloud size={18} />
                    Upload & Restore
                </label>
            </div>

            {backups.length > 0 && (
                <div className="backup-list table-container">
                    <h4>Available Backups</h4>
                    <table className="data-table">
                        <thead>
                            <tr>
                                <th>Filename</th>
                                <th>Date</th>
                                <th>Size</th>
                                <th className="actions-cell">Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            {backups.map((backup, idx) => (
                                <tr key={idx}>
                                    <td>{backup.filename}</td>
                                    <td>{new Date(backup.timestamp).toLocaleString()}</td>
                                    <td>{(backup.size / 1024).toFixed(1)} KB</td>
                                    <td className="actions-cell">
                                        <button
                                            type="button"
                                            className="btn-icon primary"
                                            onClick={() => {
                                                setSelectedLocalBackup(backup);
                                                setSelectedFile(null);
                                                setRestorePassword('');
                                                setShowRestoreModal(true);
                                            }}
                                            title="Restore this backup"
                                        >
                                            <RotateCcw size={14} />
                                        </button>
                                        <button
                                            type="button"
                                            className="btn-icon danger"
                                            onClick={() => handleDeleteBackup(backup.filename)}
                                            title="Delete this backup"
                                        >
                                            <Trash2 size={14} />
                                        </button>
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}

            {/* Create Backup Modal */}
            <Modal
                isOpen={showCreateModal}
                onClose={() => setShowCreateModal(false)}
                title="Create Encrypted Backup"
                size="sm"
                closedBy="closerequest"
            >
                        <form className="modal-form" onSubmit={handleCreateBackup}>
                            <div className="modal-body">
                                <p>
                                    Enter a password to encrypt this system backup (AES-256-GCM). You will need this password to restore the backup.
                                </p>
                                <div className="form-group">
                                    <label>Encryption Password</label>
                                    <input
                                        type="password"
                                        className="form-input"
                                        placeholder="Enter password"
                                        autoComplete="new-password"
                                        value={createPassword}
                                        onChange={(e) => setCreatePassword(e.target.value)}
                                        required
                                        autoFocus
                                    />
                                </div>
                            </div>
                            <div className="modal-footer">
                                <button type="button" className="btn btn-secondary" onClick={() => setShowCreateModal(false)}>Cancel</button>
                                <button type="submit" className="btn btn-primary" disabled={loading || !createPassword}>
                                    {loading ? <Loader2 size={16} className="spin" /> : <Save size={16} />}
                                    Encrypt & Download
                                </button>
                            </div>
                        </form>
            </Modal>

            {/* Restore Backup Modal */}
            <Modal
                isOpen={showRestoreModal}
                onClose={() => {
                    setShowRestoreModal(false);
                    setSelectedFile(null);
                    setSelectedLocalBackup(null);
                }}
                title="Restore Backup"
                size="sm"
                closedBy="closerequest"
            >
                        <form className="modal-form" onSubmit={handleRestoreBackup}>
                            <div className="modal-body">
                                <p>
                                    Restoring from: <strong>{selectedLocalBackup ? selectedLocalBackup.filename : selectedFile?.name}</strong>
                                </p>
                                <div className="form-group">
                                    <label>Decryption Password</label>
                                    <input
                                        type="password"
                                        className="form-input"
                                        placeholder="Enter backup password"
                                        autoComplete="new-password"
                                        value={restorePassword}
                                        onChange={(e) => setRestorePassword(e.target.value)}
                                        required
                                        autoFocus
                                    />
                                </div>
                            </div>
                            <div className="modal-footer">
                                <button type="button" className="btn btn-secondary" onClick={() => {
                                    setShowRestoreModal(false);
                                    setSelectedFile(null);
                                    setSelectedLocalBackup(null);
                                }}>Cancel</button>
                                <button type="submit" className="btn btn-warning" disabled={loading || !restorePassword}>
                                    {loading ? <Loader2 size={16} className="spin" /> : <RotateCcw size={16} />}
                                    Confirm Restore
                                </button>
                            </div>
                        </form>
            </Modal>
        </div>
    );
};


export default BackupRestore;
