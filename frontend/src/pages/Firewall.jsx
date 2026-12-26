import React, { useEffect, useState } from 'react';
import { Shield, Plus, RefreshCw, X, Trash2, ShieldOff, Sparkles } from 'lucide-react';
import './Firewall.css';
import { API_ENDPOINTS, authFetch, readApiError } from '../apiConfig';
import FirewallAliasesPanel from './firewall/FirewallAliasesPanel';
import FirewallModals from './firewall/FirewallModals';
import { useConfirm, useNotify } from '../components/FeedbackContext';
import Modal from '../components/Modal';

const Firewall = () => {
    const confirm = useConfirm();
    const notify = useNotify();
    const [rules, setRules] = useState([]);
    const [loading, setLoading] = useState(true);
    const [errorHeader, setErrorHeader] = useState(null);
    const [showModal, setShowModal] = useState(false);
    const [duplicateDetected, setDuplicateDetected] = useState(false);
    const [firewallEnabled, setFirewallEnabled] = useState(true);
    const [togglingFirewall, setTogglingFirewall] = useState(false);
    const [cleanupResult, setCleanupResult] = useState(null);
    const [cleaningUp, setCleaningUp] = useState(false);

    // State for editing
    const [isEditing, setIsEditing] = useState(false);
    const [editingHandle, setEditingHandle] = useState(null);

    // New Rule Form State
    const [newRule, setNewRule] = useState({
        family: 'inet',
        table: 'filter',
        chain: 'INPUT',
        raw: 'tcp dport 8080 accept',
        comment: ''
    });

    const [_families] = useState(['inet', 'ip', 'ip6']);
    const [tables] = useState(['filter', 'nat', 'mangle']);
    const [chains] = useState(['INPUT', 'OUTPUT', 'FORWARD', 'PREROUTING', 'POSTROUTING']);

    // Derived lists from fetching rules
    const availableTables = React.useMemo(() => {
        const set = new Set(tables);
        rules.forEach(r => set.add(r.table));
        return Array.from(set).sort();
    }, [rules, tables]);

    const availableChains = React.useMemo(() => {
        const set = new Set(chains);
        rules.forEach(r => set.add(r.chain));
        return Array.from(set).sort();
    }, [rules, chains]);

    // Debug Log State
    const [debugLog, setDebugLog] = useState([]);

    // Aliases State
    const [aliases, setAliases] = useState([]);
    const [showAliasModal, setShowAliasModal] = useState(false);
    const [editingAlias, setEditingAlias] = useState(null);
    const [aliasForm, setAliasForm] = useState({
        name: '',
        type: 'ip',
        values: '',
        description: ''
    });

    const addLog = (msg) => {
        setDebugLog(prev => [...prev, `${new Date().toLocaleTimeString()} - ${msg}`]);
    };

    const openAddModal = () => {
        setIsEditing(false);
        setEditingHandle(null);
        setDebugLog([]); // Clear log
        setDuplicateDetected(false);

        // Auto-select valid defaults from existing rules
        let defaultFamily = 'inet';
        let defaultTable = 'filter';
        let defaultChain = 'INPUT';

        if (rules.length > 0) {
            // Pick the first rule's context as a valid baseline
            const r = rules[0];
            defaultFamily = r.family;
            defaultTable = r.table;
            defaultChain = r.chain;

            // Try to find an 'INPUT' chain if possible, as that's what users usually want
            const inputRule = rules.find(x => x.chain.includes('INPUT'));
            if (inputRule) {
                defaultFamily = inputRule.family;
                defaultTable = inputRule.table;
                defaultChain = inputRule.chain;
            }
        }

        // Delay log slightly to ensure modal is open or just pre-fill log
        // (State update batching might mean this log is cleared if we setDebugLog([]) right above)
        // actually setDebugLog([]) is functional update safe usually but let's just push initial state
        // setDebugLog([`${new Date().toLocaleTimeString()} - Defaults set to: ${defaultFamily} ${defaultTable} ${defaultChain}`]);

        setNewRule({
            family: defaultFamily,
            table: defaultTable,
            chain: defaultChain,
            raw: 'tcp dport 8080 accept',
            comment: ''
        });
        setShowModal(true);
    };

    const openEditModal = (rule) => {
        setIsEditing(true);
        setEditingHandle(rule.handle); // Store handle to delete later
        setDebugLog([]);
        setDuplicateDetected(false);

        setNewRule({
            family: rule.family || 'inet',
            table: rule.table,
            chain: rule.chain,
            raw: formatRule(rule.raw), // Convert JSON to readable string for editing
            comment: rule.comment || ''
        });
        setShowModal(true);
    };

    // Helper to make JSON rules readable
    const formatRule = (raw) => {
        try {
            // Check if it looks like JSON
            if (raw && raw.trim().startsWith('[')) {
                const expressions = JSON.parse(raw);
                const parts = [];

                for (const expr of expressions) {
                    const formatted = formatExpression(expr);
                    if (formatted) parts.push(formatted);
                }

                return parts.join(' ').trim() || raw;
            }
            return raw;
        } catch {
            return raw; // Fallback
        }
    };

    // Helper to format individual NFTables expressions
    const formatExpression = (expr) => {
        // Match expression (e.g., iifname "eth0", tcp dport 22)
        if (expr.match) {
            const { left, op, right } = expr.match;
            const leftStr = formatMatchLeft(left);
            const rightStr = formatMatchRight(right);
            const opStr = op === '==' ? '' : ` ${op}`;
            return `${leftStr}${opStr} ${rightStr}`;
        }

        // Verdict expressions
        if ('accept' in expr) return 'accept';
        if ('drop' in expr) return 'drop';
        if ('reject' in expr) return 'reject';
        if ('return' in expr) return 'return';

        // Jump/Goto
        if (expr.jump) return `jump ${expr.jump.target}`;
        if (expr.goto) return `goto ${expr.goto.target}`;

        // Masquerade
        if ('masquerade' in expr) return 'masquerade';

        // DNAT/SNAT
        if (expr.dnat) {
            const addr = expr.dnat.addr ? formatMatchRight(expr.dnat.addr) : '';
            const port = expr.dnat.port ? `:${expr.dnat.port}` : '';
            return `dnat to ${addr}${port}`;
        }
        if (expr.snat) {
            const addr = expr.snat.addr ? formatMatchRight(expr.snat.addr) : '';
            const port = expr.snat.port ? `:${expr.snat.port}` : '';
            return `snat to ${addr}${port}`;
        }

        // Counter (usually silent in nftables syntax, but we can show it)
        if (expr.counter) {
            return `counter packets ${expr.counter.packets || 0} bytes ${expr.counter.bytes || 0}`;
        }

        // Limit
        if (expr.limit) {
            return `limit rate ${expr.limit.rate}/${expr.limit.per}`;
        }

        // CT (connection tracking)
        if (expr.ct) {
            if (expr.ct.key) return `ct ${expr.ct.key}`;
            if (expr.ct.state) return `ct state ${expr.ct.state}`;
            if (expr.ct.status) return `ct status ${expr.ct.status}`;
        }

        // Log
        if (expr.log) {
            return `log ${expr.log.prefix ? `prefix "${expr.log.prefix}"` : ''}`;
        }

        // If we can't parse it, return nothing (skip)
        return '';
    };

    // Format the left side of a match expression
    const formatMatchLeft = (left) => {
        // Meta expressions (iifname, oifname, etc.)
        if (left.meta) {
            return left.meta.key;
        }

        // Payload expressions (tcp dport, ip saddr, etc.)
        if (left.payload) {
            const { protocol, field } = left.payload;
            return `${protocol} ${field}`;
        }

        // CT state/status
        if (left.ct) {
            if (left.ct.key) return `ct ${left.ct.key}`;
            if (left.ct.state) return `ct state`;
            if (left.ct.status) return `ct status`;
        }

        return JSON.stringify(left);
    };

    // Format the right side of a match expression
    const formatMatchRight = (right) => {
        // Simple values
        if (typeof right === 'string' || typeof right === 'number') {
            return `"${right}"`;
        }

        // Array of values (e.g., ct state established,related)
        if (Array.isArray(right)) {
            return right.join(',');
        }

        // Prefix notation (CIDR)
        if (right.prefix) {
            return `${right.prefix.addr}/${right.prefix.len}`;
        }

        // Range
        if (right.range) {
            return `${right.range[0]}-${right.range[1]}`;
        }

        // Set
        if (right.set) {
            return `{ ${right.set.join(', ')} }`;
        }

        return JSON.stringify(right);
    };


    const fetchRules = () => {
        setLoading(true);
        authFetch(API_ENDPOINTS.FIREWALL)
            .then(res => {
                if (res.headers.get("X-Start-Warning")) {
                    setErrorHeader(res.headers.get("X-Start-Warning"));
                } else {
                    setErrorHeader(null);
                }
                // Handle non-JSON, potentially empty responses (e.g. from pre-flight)
                return res.text().then(text => text ? JSON.parse(text) : []);
            })
            .then(data => {
                // Ensure data is array
                const rulesArray = Array.isArray(data) ? data : [];
                setRules(rulesArray);
                setLoading(false);
            })
            .catch(err => {
                console.error("Fetch error:", err);
                setLoading(false);
                setRules([]); // Fallback
            });
    };

    const handleSubmitRule = async (forceDuplicate = false) => {
        // Clear previous logs at the start of each attempt
        setDebugLog([]);

        addLog("Submit clicked. Validating...");
        addLog(`Target: ${newRule.table} | ${newRule.chain}`);

        // If Editing: Delete the old rule first
        if (isEditing && editingHandle) {
            try {
                addLog(`Deleting old rule handle ${editingHandle}...`);
                const params = new URLSearchParams({
                    family: newRule.family,
                    table: newRule.table,
                    chain: newRule.chain,
                    handle: editingHandle
                });
                await authFetch(`${API_ENDPOINTS.FIREWALL}?${params}`, { method: 'DELETE' });
                addLog("Delete success.");
            } catch (err) {
                console.error("Failed to delete while editing:", err);
                addLog(`Delete failed: ${err.message}`);
                return;
            }
        }

        // Add the new rule
        try {
            addLog("Sending POST request to backend...");
            const headers = { 'Content-Type': 'application/json' };
            if (forceDuplicate) {
                headers['X-Force-Duplicate'] = 'true';
            }
            const res = await authFetch(API_ENDPOINTS.FIREWALL, {
                method: 'POST',
                headers,
                body: JSON.stringify(newRule)
            });

            addLog(`Response status: ${res.status}`);

            if (res.status === 409) {
                // Duplicate detected — parse the message and offer override
                let msg = 'A rule with the same expression already exists in this chain.';
                try {
                    const body = await res.json();
                    if (body.message) msg = body.message;
                } catch { /* ignore parse errors */ }

                addLog(`⚠ DUPLICATE DETECTED: ${msg}`);
                addLog('→ Click "Add Anyway" below to add it regardless.');
                setDuplicateDetected(true);
                return;
            }

            if (res.ok) {
                addLog("Success! Refreshing rules...");
                setDuplicateDetected(false);
                setTimeout(() => {
                    setShowModal(false);
                    fetchRules();
                }, 1000);
            } else {
                const text = await res.text();
                console.error("Backend error:", text);
                addLog(`Backend Error: ${text}`);
                // Don't close modal - let user see error and retry
            }
        } catch (err) {
            console.error("Network error:", err);
            addLog(`Network Error: ${err.message}`);
            // Don't close modal - let user see error and retry
        }
    };

    // Delete Confirmation State
    const [deleteTarget, setDeleteTarget] = useState(null);

    const handleDeleteRule = async (rule) => {
        // Only set target, do not perform action yet
        setDeleteTarget(rule);
    };

    const confirmDelete = async () => {
        if (!deleteTarget) return;

        try {
            const params = new URLSearchParams({
                family: deleteTarget.family || 'inet', // Default if missing from parsing
                table: deleteTarget.table,
                chain: deleteTarget.chain,
                handle: deleteTarget.handle
            });
            const res = await authFetch(`${API_ENDPOINTS.FIREWALL}?${params}`, {
                method: 'DELETE'
            });
            if (res.ok) {
                fetchRules();
                notify('Firewall rule deleted', 'success');
            } else {
                notify(await readApiError(res, 'Failed to delete rule'), 'danger');
            }
        } catch (err) {
            console.error(err);
            notify('Network error deleting rule', 'danger');
        }
        setDeleteTarget(null);
    };

    // Alias Functions
    const fetchAliases = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.FIREWALL_ALIASES);
            const data = await res.json();
            setAliases(Array.isArray(data) ? data : []);
        } catch (err) {
            console.error("Failed to fetch aliases:", err);
            setAliases([]);
        }
    };

    const openAddAliasModal = () => {
        setEditingAlias(null);
        setAliasForm({ name: '', type: 'ip', values: '', description: '' });
        setShowAliasModal(true);
    };

    const openEditAliasModal = (alias) => {
        setEditingAlias(alias);
        setAliasForm({
            name: alias.name,
            type: alias.type,
            values: alias.values.join('\n'),
            description: alias.description || ''
        });
        setShowAliasModal(true);
    };

    const handleSaveAlias = async () => {
        // Validate name
        if (!aliasForm.name || !aliasForm.name.match(/^[A-Z][A-Z0-9_]*$/)) {
            notify('Alias name must start with uppercase letter and contain only uppercase letters, numbers, and underscores', 'warning');
            return;
        }

        // Parse values
        const values = aliasForm.values.split('\n')
            .map(v => v.trim())
            .filter(v => v !== '');

        if (values.length === 0) {
            notify('Please provide at least one value', 'warning');
            return;
        }

        const payload = {
            name: aliasForm.name,
            type: aliasForm.type,
            values: values,
            description: aliasForm.description
        };

        try {
            const method = editingAlias ? 'PUT' : 'POST';
            const res = await authFetch(API_ENDPOINTS.FIREWALL_ALIASES, {
                method,
                body: JSON.stringify(payload)
            });

            if (res.ok) {
                setShowAliasModal(false);
                fetchAliases();
                fetchRules(); // Refresh rules as firewall was regenerated
                notify('Alias saved', 'success');
            } else {
                const detail = await readApiError(res, 'Failed to save alias');
                notify(`Failed to save alias: ${detail}`, 'danger');
            }
        } catch (err) {
            console.error("Error saving alias:", err);
            notify(`Error: ${err.message}`, 'danger');
        }
    };

    const handleDeleteAlias = async (name) => {
        if (!(await confirm(`Delete alias "${name}"? This will regenerate the firewall.`))) {
            return;
        }

        try {
            const res = await authFetch(`${API_ENDPOINTS.FIREWALL_ALIASES}?name=${encodeURIComponent(name)}`, {
                method: 'DELETE'
            });

            if (res.ok) {
                fetchAliases();
                fetchRules();
                notify(`Deleted alias "${name}"`, 'success');
            } else {
                const detail = await readApiError(res, 'Failed to delete alias');
                notify(`Failed to delete alias: ${detail}`, 'danger');
            }
        } catch (err) {
            console.error("Error deleting alias:", err);
            notify(`Error: ${err.message}`, 'danger');
        }
    };

    useEffect(() => {
        // eslint-disable-next-line react-hooks/set-state-in-effect
        fetchRules();
        fetchAliases();
        fetchFirewallStatus();
    }, []);

    const fetchFirewallStatus = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.FIREWALL_STATUS);
            if (res.ok) {
                const data = await res.json();
                setFirewallEnabled(data.enabled !== false);
            }
        } catch (err) {
            console.error('Failed to fetch firewall status:', err);
        }
    };

    const handleToggleFirewall = async () => {
        const newState = !firewallEnabled;
        const action = newState ? 'enable' : 'disable';
        if (!(await confirm(`Are you sure you want to ${action} the firewall? ${!newState ? 'All traffic will be allowed through without filtering.' : 'Full firewall rules will be re-applied.'}`)))
            return;

        setTogglingFirewall(true);
        try {
            const res = await authFetch(API_ENDPOINTS.FIREWALL_TOGGLE, {
                method: 'POST',
                body: JSON.stringify({ enabled: newState })
            });
            if (res.ok) {
                setFirewallEnabled(newState);
                fetchRules();
                notify(`Firewall ${newState ? 'enabled' : 'disabled'}`, 'success');
            } else {
                notify(await readApiError(res, 'Failed to toggle firewall'), 'danger');
            }
        } catch (err) {
            console.error('Toggle firewall error:', err);
            notify('Network error toggling firewall', 'danger');
        } finally {
            setTogglingFirewall(false);
        }
    };

    const handleCleanup = async () => {
        if (!(await confirm('This will remove exact duplicate rules and rules referencing interfaces that no longer exist. Continue?')))
            return;

        setCleaningUp(true);
        try {
            const res = await authFetch(API_ENDPOINTS.FIREWALL_CLEANUP, {
                method: 'POST'
            });
            if (res.ok) {
                const data = await res.json();
                setCleanupResult(data);
                fetchRules();
            } else {
                notify(await readApiError(res, 'Cleanup failed'), 'danger');
            }
        } catch (err) {
            console.error('Cleanup error:', err);
            notify('Network error during cleanup', 'danger');
        } finally {
            setCleaningUp(false);
        }
    };

    return (
        <div className="firewall-container">

            <FirewallModals
                deleteTarget={deleteTarget}
                setDeleteTarget={setDeleteTarget}
                confirmDelete={confirmDelete}
                showModal={showModal}
                setShowModal={setShowModal}
                isEditing={isEditing}
                debugLog={debugLog}
                newRule={newRule}
                setNewRule={setNewRule}
                availableTables={availableTables}
                availableChains={availableChains}
                duplicateDetected={duplicateDetected}
                handleSubmitRule={handleSubmitRule}
                showAliasModal={showAliasModal}
                setShowAliasModal={setShowAliasModal}
                editingAlias={editingAlias}
                aliasForm={aliasForm}
                setAliasForm={setAliasForm}
                handleSaveAlias={handleSaveAlias}
                cleanupResult={cleanupResult}
                setCleanupResult={setCleanupResult}
            />
            {/* Firewall Status Banner */}
            {!firewallEnabled && (
                <div className="firewall-disabled-banner">
                    <ShieldOff size={22} />
                    <div>
                        <strong>Firewall is DISABLED</strong>
                        <span>All traffic is being passed through without filtering. Enable the firewall to restore protection.</span>
                    </div>
                </div>
            )}

            <div className="page-header">

                <div className="title-area">
                    <Shield size={28} className="text-primary" />
                    <div>
                        <h2>NFTables Policies</h2>
                        <p className="subtitle">Manage network filtering tables and chains</p>
                    </div>
                </div>
                <div className="header-actions">
                    <label className="fw-toggle" title={firewallEnabled ? 'Disable Firewall' : 'Enable Firewall'}>
                        <input
                            type="checkbox"
                            checked={firewallEnabled}
                            onChange={handleToggleFirewall}
                            disabled={togglingFirewall}
                        />
                        <span className="fw-toggle-slider"></span>
                        <span className="fw-toggle-label">{firewallEnabled ? 'Enabled' : 'Disabled'}</span>
                    </label>
                    <button
                        type="button"
                        className="btn-icon cleanup-btn"
                        onClick={handleCleanup}
                        disabled={cleaningUp}
                        title="Remove duplicate & stale rules"
                    >
                        <Sparkles size={20} className={cleaningUp ? 'spin' : ''} />
                    </button>
                    <button type="button" className="btn-icon" onClick={fetchRules} title="Refresh Rules">
                        <RefreshCw size={20} className={loading ? "spin" : ""} />
                    </button>
                    <button type="button" className="btn btn-primary" onClick={openAddModal}>
                        <Plus size={18} />
                        Add Rule
                    </button>
                </div>
            </div>

            {errorHeader && (
                <div className="alert alert-warning">
                    <strong>Note:</strong> {errorHeader}
                </div>
            )}

            <FirewallAliasesPanel
                aliases={aliases}
                openAddAliasModal={openAddAliasModal}
                openEditAliasModal={openEditAliasModal}
                handleDeleteAlias={handleDeleteAlias}
            />
            <div className="firewall-table-container glass-panel">
                <table className="data-table table-sticky fw-table">
                    <thead>
                        <tr>
                            <th className="col-table">Table</th>
                            <th className="col-chain">Chain</th>
                            <th className="col-handle">Handle</th>
                            <th className="col-rule">Rule Details</th>
                            <th className="col-comment">Comment</th>
                            <th className="col-actions"></th>
                        </tr>
                    </thead>
                    <tbody>
                        {loading && !rules.length ? (
                            <tr>
                                <td colSpan="6" className="empty-state-cell">Loading firewall ruleset...</td>
                            </tr>
                        ) : rules.length === 0 ? (
                            <tr>
                                <td colSpan="6" className="empty-state-cell">No active rules found in NFTables.</td>
                            </tr>
                        ) : (
                            rules.map((rule, idx) => (
                                <tr key={rule.handle || idx}>
                                    <td>{rule.table}</td>
                                    <td><span className="chain-badge">{rule.chain}</span></td>
                                    <td className="monospace text-muted">{rule.handle}</td>
                                    <td className="monospace code-block" title={rule.raw}>
                                        {formatRule(rule.raw)}
                                    </td>
                                    <td className="text-muted">{rule.comment || '-'}</td>
                                    <td>
                                        <div className="fw-row-actions">
                                            <button
                                                type="button"
                                                className="btn-icon fw-edit-btn"
                                                title="Edit Rule"
                                                onClick={() => openEditModal(rule)}
                                            >
                                                {/* Edit Icon (Pencil) */}
                                                <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M17 3a2.828 2.828 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5L17 3z"></path></svg>
                                            </button>
                                            <button
                                                type="button"
                                                className="btn-icon danger"
                                                title="Delete Rule"
                                                onClick={() => handleDeleteRule(rule)}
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
    );
};

export default Firewall;
