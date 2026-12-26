import React from 'react';
import { Plus, Trash2 } from 'lucide-react';

const FirewallAliasesPanel = ({ aliases, openAddAliasModal, openEditAliasModal, handleDeleteAlias }) => (
    <>
            {/* Aliases Section */}
            <div className="glass-panel mb-6">
                <div className="panel-header">
                    <div>
                        <h3>Firewall Aliases</h3>
                        <p className="panel-subtitle">
                            Named groups of IPs, networks, or ports (use $ALIAS_NAME in rules)
                        </p>
                    </div>
                    <button type="button" className="btn btn-primary" onClick={openAddAliasModal}>
                        <Plus size={18} />
                        Add Alias
                    </button>
                </div>
                <div className="table-container">
                    <table className="data-table table-sticky fw-table">
                        <thead>
                            <tr>
                                <th className="fw-col-name">Name</th>
                                <th className="fw-col-type">Type</th>
                                <th>Values</th>
                                <th className="fw-col-desc">Description</th>
                                <th className="fw-col-actions"></th>
                            </tr>
                        </thead>
                        <tbody>
                            {aliases.length === 0 ? (
                                <tr>
                                    <td colSpan="5" className="empty-state-cell">
                                        No aliases defined. Create an alias to group IPs, networks, or ports.
                                    </td>
                                </tr>
                            ) : (
                                aliases.map((alias) => (
                                    <tr key={alias.name}>
                                        <td className="monospace text-primary font-semibold">
                                            ${alias.name}
                                        </td>
                                        <td>
                                            <span className="chain-badge">
                                                {alias.type.toUpperCase()}
                                            </span>
                                        </td>
                                        <td className="monospace code-block text-sm">
                                            {alias.values.length} {alias.type === 'port' ? 'port(s)' : alias.type === 'network' ? 'network(s)' : 'address(es)'}
                                        </td>
                                        <td className="text-muted">{alias.description || '-'}</td>
                                        <td>
                                            <div className="fw-row-actions">
                                                <button
                                                    type="button"
                                                    className="btn-icon"
                                                    title="Edit Alias"
                                                    onClick={() => openEditAliasModal(alias)}
                                                >
                                                    <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M17 3a2.828 2.828 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5L17 3z"></path></svg>
                                                </button>
                                                <button
                                                    type="button"
                                                    className="btn-icon danger"
                                                    title="Delete Alias"
                                                    onClick={() => handleDeleteAlias(alias.name)}
                                                >
                                                    <Trash2 size={16} />
                                                </button>
                                            </div>
                                        </td>
                                    </tr>
                                ))
                            )}
                        </tbody>
                    </table>
                </div>
            </div>
    </>
);

export default FirewallAliasesPanel;
