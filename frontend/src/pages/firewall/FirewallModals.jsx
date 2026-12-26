import React from 'react';
import Modal from '../../components/Modal';

const FirewallModals = ({
    deleteTarget, setDeleteTarget, confirmDelete,
    showModal, setShowModal, isEditing, debugLog, newRule, setNewRule,
    availableTables, availableChains, duplicateDetected, handleSubmitRule,
    showAliasModal, setShowAliasModal, editingAlias, aliasForm, setAliasForm, handleSaveAlias,
    cleanupResult, setCleanupResult,
}) => (
    <>
            {/* Inject Confirmation Modal */}
            <Modal
                isOpen={Boolean(deleteTarget)}
                onClose={() => setDeleteTarget(null)}
                title="Confirm Delete"
                size="sm"
                closedBy="any"
            >
                        <div className="modal-body">
                            <p>Are you sure you want to delete this rule?</p>
                            {deleteTarget && (
                                <div className="code-block monospace">
                                    {deleteTarget.table} {deleteTarget.chain} handle {deleteTarget.handle}
                                </div>
                            )}
                        </div>
                        <div className="modal-footer">
                            <button type="button" className="btn btn-secondary" onClick={() => setDeleteTarget(null)} autoFocus>Cancel</button>
                            <button type="button" className="btn btn-danger" onClick={confirmDelete}>
                                Delete
                            </button>
                        </div>
            </Modal>

            {/* Add/Edit Rule Modal */}
            <Modal
                isOpen={showModal}
                onClose={() => setShowModal(false)}
                title={isEditing ? 'Edit Rule' : 'Add New Rule'}
                size="lg"
                closedBy="closerequest"
            >
                        <div className="modal-body">
                            {/* Debug Box */}
                            <div className="fw-debug-log">
                                <div className="fw-debug-log-title">Status Log:</div>
                                {debugLog.length === 0 ? <div className="opacity-50">- Waiting -</div> : debugLog.map((l, i) => <div key={i}>{l}</div>)}
                            </div>

                            <div className="form-group">
                                <label>Unsure Family/Table? Use 'inet' 'filter' for standard firewall.</label>
                            </div>
                            <div className="fw-triple-grid">
                                <div className="form-group">
                                    <label>Family</label>
                                    <select
                                        className="form-select"
                                        value={newRule.family}
                                        onChange={e => setNewRule({ ...newRule, family: e.target.value })}
                                    >
                                        <option value="inet">inet (IPv4 + IPv6 - Recommended)</option>
                                        <option value="ip">ip (IPv4 only)</option>
                                        <option value="ip6">ip6 (IPv6 only)</option>
                                    </select>
                                    <small className="form-hint">Use 'inet' for rules that apply to both IP versions</small>
                                </div>
                                <div className="form-group">
                                    <label>Table</label>
                                    <select
                                        className="form-select"
                                        value={newRule.table}
                                        onChange={e => setNewRule({ ...newRule, table: e.target.value })}
                                    >
                                        {availableTables.map(t => <option key={t} value={t}>{t}</option>)}
                                    </select>
                                </div>
                                <div className="form-group">
                                    <label>Chain</label>
                                    <select
                                        className="form-select"
                                        value={newRule.chain}
                                        onChange={e => setNewRule({ ...newRule, chain: e.target.value })}
                                    >
                                        {availableChains.map(c => <option key={c} value={c}>{c}</option>)}
                                    </select>
                                </div>
                            </div>

                            <div className="form-group">
                                <label>Rule Statement</label>
                                <input
                                    type="text"
                                    className="form-input"
                                    value={newRule.raw}
                                    onChange={e => setNewRule({ ...newRule, raw: e.target.value })}
                                />
                            </div>
                            <div className="form-group">
                                <label>Comment</label>
                                <input
                                    type="text"
                                    className="form-input"
                                    placeholder="Optional description for this rule"
                                    value={newRule.comment}
                                    onChange={e => setNewRule({ ...newRule, comment: e.target.value })}
                                />
                            </div>

                            {/* IPv6 Examples Section */}
                            <div className="fw-examples-box">
                                <strong className="fw-examples-title">IPv6 Rule Examples:</strong>
                                <div className="fw-examples-list">
                                    <code>
                                        ip6 saddr 2001:db8::/32 accept
                                    </code>
                                    <code>
                                        tcp dport 80 accept comment "works with inet family"
                                    </code>
                                    <code>
                                        ip6 nexthdr icmpv6 accept comment "ICMPv6"
                                    </code>
                                </div>
                                <small className="form-hint mt-2">
                                    Note: ICMPv6 is already allowed by default (required for IPv6)
                                </small>
                            </div>
                        </div>
                        <div className="modal-footer fw-modal-footer">
                            {duplicateDetected && (
                                <div className="alert alert-warning w-full">
                                    ⚠ A rule with this expression already exists. Add it anyway?
                                </div>
                            )}
                            <div className="fw-modal-footer-actions">
                                <button type="button" className="btn btn-secondary" onClick={() => setShowModal(false)}>Cancel</button>
                                {duplicateDetected && (
                                    <button
                                        type="button"
                                        className="btn btn-warning"
                                        onClick={() => handleSubmitRule(true)}
                                    >
                                        Add Anyway
                                    </button>
                                )}
                                <button type="button" className="btn btn-primary" onClick={() => handleSubmitRule(false)}>
                                    {isEditing ? 'CONFIRM EDIT' : 'CONFIRM ADD'}
                                </button>
                            </div>
                        </div>
            </Modal>

            {/* Alias Add/Edit Modal */}
            <Modal
                isOpen={showAliasModal}
                onClose={() => setShowAliasModal(false)}
                title={editingAlias ? 'Edit Alias' : 'Add New Alias'}
                closedBy="closerequest"
            >
                        <div className="modal-body">
                            <div className="form-group">
                                <label>Alias Name</label>
                                <input
                                    type="text"
                                    className="form-input"
                                    placeholder="TRUSTED_SERVERS"
                                    value={aliasForm.name}
                                    onChange={e => setAliasForm({ ...aliasForm, name: e.target.value.toUpperCase() })}
                                    disabled={editingAlias !== null}
                                />
                                <small className="form-hint">Uppercase letters, numbers, and underscores only</small>
                            </div>

                            <div className="form-group">
                                <label>Type</label>
                                <select
                                    className="form-select"
                                    value={aliasForm.type}
                                    onChange={e => setAliasForm({ ...aliasForm, type: e.target.value })}
                                >
                                    <option value="ip">IP Address</option>
                                    <option value="network">Network (CIDR)</option>
                                    <option value="port">Port</option>
                                </select>
                            </div>

                            <div className="form-group">
                                <label>Values (one per line)</label>
                                <textarea
                                    className="form-textarea"
                                    rows="6"
                                    placeholder={aliasForm.type === 'ip' ? '192.168.1.10\n192.168.1.20' : aliasForm.type === 'network' ? '192.168.0.0/24\n10.0.0.0/8' : '80\n443\n8080-8090'}
                                    value={aliasForm.values}
                                    onChange={e => setAliasForm({ ...aliasForm, values: e.target.value })}
                                />
                            </div>

                            <div className="form-group">
                                <label>Description (Optional)</label>
                                <input
                                    type="text"
                                    className="form-input"
                                    placeholder="Servers allowed admin access"
                                    value={aliasForm.description}
                                    onChange={e => setAliasForm({ ...aliasForm, description: e.target.value })}
                                />
                            </div>
                        </div>
                        <div className="modal-footer">
                            <button type="button" className="btn btn-secondary" onClick={() => setShowAliasModal(false)}>Cancel</button>
                            <button type="button" className="btn btn-primary" onClick={handleSaveAlias}>
                                {editingAlias ? 'SAVE CHANGES' : 'CREATE ALIAS'}
                            </button>
                        </div>
            </Modal>
            {/* Cleanup Results Modal */}
            <Modal
                isOpen={Boolean(cleanupResult)}
                onClose={() => setCleanupResult(null)}
                title="Cleanup Results"
                size="sm"
                closedBy="any"
            >
                        <div className="modal-body">
                            {cleanupResult && (
                            <>
                            <div className="cleanup-stats">
                                <div className="cleanup-stat">
                                    <span className="stat-value">{cleanupResult.duplicates_removed || 0}</span>
                                    <span className="stat-label">Duplicate rules removed</span>
                                </div>
                                <div className="cleanup-stat">
                                    <span className="stat-value">{cleanupResult.stale_removed || 0}</span>
                                    <span className="stat-label">Stale rules removed</span>
                                </div>
                            </div>
                            {cleanupResult.details && cleanupResult.details.length > 0 && (
                                <div className="cleanup-details">
                                    <h4>Details</h4>
                                    <div className="cleanup-detail-list">
                                        {cleanupResult.details.map((d, i) => (
                                            <div key={i} className="cleanup-detail-item">
                                                <span className={`badge ${d.reason === 'duplicate' ? 'badge-warning' : 'badge-danger'}`}>{d.reason}</span>
                                                <span className="monospace">{d.table}/{d.chain} handle {d.handle}</span>
                                            </div>
                                        ))}
                                    </div>
                                </div>
                            )}
                            {(cleanupResult.duplicates_removed === 0 && cleanupResult.stale_removed === 0) && (
                                <p className="text-center text-muted mt-4">
                                    ✓ No duplicate or stale rules found. Firewall is clean!
                                </p>
                            )}
                            </>
                            )}
                        </div>
                        <div className="modal-footer">
                            <button type="button" className="btn btn-primary" onClick={() => setCleanupResult(null)}>Close</button>
                        </div>
            </Modal>
    </>
);

export default FirewallModals;
