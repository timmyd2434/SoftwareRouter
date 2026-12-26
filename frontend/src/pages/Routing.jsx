import React, { useEffect, useState } from 'react';
import { Route, Plus, RefreshCw, Trash2 } from 'lucide-react';
import './Routing.css';
import { API_ENDPOINTS, authFetch, readApiError } from '../apiConfig';
import { useConfirm, useNotify } from '../components/FeedbackContext';
import Modal from '../components/Modal';

const Routing = () => {
    const confirm = useConfirm();
    const notify = useNotify();
    const [routes, setRoutes] = useState([]);
    const [loading, setLoading] = useState(true);
    const [showModal, setShowModal] = useState(false);

    const [newRoute, setNewRoute] = useState({
        destination: '',
        gateway: '',
        metric: 0,
        comment: ''
    });

    const fetchRoutes = async () => {
        setLoading(true);
        try {
            const res = await authFetch(API_ENDPOINTS.ROUTES);
            if (res.ok) {
                const data = await res.json();
                setRoutes(data || []);
            }
        } catch (err) {
            console.error("Failed to fetch routes:", err);
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        fetchRoutes();
    }, []);

    const handleSubmit = async () => {
        try {
            const res = await authFetch(API_ENDPOINTS.ROUTES, {
                method: 'POST',
                body: JSON.stringify({
                    destination: newRoute.destination,
                    gateway: newRoute.gateway,
                    metric: parseInt(newRoute.metric, 10) || 0,
                    comment: newRoute.comment
                })
            });

            if (res.ok) {
                setShowModal(false);
                setNewRoute({ destination: '', gateway: '', metric: 0, comment: '' });
                fetchRoutes();
                notify('Static route added', 'success');
            } else {
                notify(await readApiError(res, 'Failed to add route'), 'danger');
            }
        } catch (err) {
            console.error(err);
            notify('Network error adding route', 'danger');
        }
    };

    const handleDelete = async (id) => {
        if (!(await confirm('Delete this route?'))) return;
        try {
            const res = await authFetch(`${API_ENDPOINTS.ROUTES}?id=${encodeURIComponent(id)}`, {
                method: 'DELETE'
            });
            if (res.ok) {
                fetchRoutes();
                notify('Static route deleted', 'success');
            } else {
                notify(await readApiError(res, 'Failed to delete route'), 'danger');
            }
        } catch (err) {
            console.error(err);
            notify('Network error deleting route', 'danger');
        }
    };

    return (
        <div className="routing-container">
            <div className="page-header">
                <div className="title-area">
                    <Route size={28} className="text-secondary" />
                    <div>
                        <h2>Static Routes</h2>
                        <p className="subtitle">Manage custom routing table entries</p>
                    </div>
                </div>
                <div className="header-actions">
                    <button type="button" className="btn-icon" onClick={fetchRoutes} title="Refresh">
                        <RefreshCw size={20} className={loading ? "spin" : ""} />
                    </button>
                    <button type="button" className="btn btn-primary" onClick={() => setShowModal(true)}>
                        <Plus size={18} />
                        Add Route
                    </button>
                </div>
            </div>

            <div className="glass-panel routing-table-panel table-container">
                <table className="data-table">
                    <thead>
                        <tr>
                            <th>Destination</th>
                            <th>Gateway</th>
                            <th>Metric</th>
                            <th>Comment</th>
                            <th className="routing-actions-col"></th>
                        </tr>
                    </thead>
                    <tbody>
                        {loading && !routes.length ? (
                            <tr><td colSpan="5" className="text-center p-4">Loading routes...</td></tr>
                        ) : routes.length === 0 ? (
                            <tr><td colSpan="5" className="text-center p-4 text-muted">No static routes defined</td></tr>
                        ) : (
                            routes.map(route => (
                                <tr key={route.id}>
                                    <td className="monospace font-bold">{route.destination}</td>
                                    <td className="monospace">{route.gateway}</td>
                                    <td>{route.metric}</td>
                                    <td className="text-muted">{route.comment || '-'}</td>
                                    <td>
                                        <button type="button" className="btn-icon danger" onClick={() => handleDelete(route.id)} title="Delete route">
                                            <Trash2 size={16} />
                                        </button>
                                    </td>
                                </tr>
                            ))
                        )}
                    </tbody>
                </table>
            </div>

            <Modal
                isOpen={showModal}
                onClose={() => setShowModal(false)}
                title="Add Static Route"
                closedBy="closerequest"
            >
                        <div className="modal-body">
                            <div className="form-group">
                                <label>Destination Network (CIDR)</label>
                                <input
                                    type="text"
                                    className="form-input"
                                    placeholder="e.g. 10.20.0.0/24"
                                    value={newRoute.destination}
                                    onChange={e => setNewRoute({ ...newRoute, destination: e.target.value })}
                                />
                            </div>
                            <div className="form-group">
                                <label>Gateway IP</label>
                                <input
                                    type="text"
                                    className="form-input"
                                    placeholder="e.g. 192.168.1.1"
                                    value={newRoute.gateway}
                                    onChange={e => setNewRoute({ ...newRoute, gateway: e.target.value })}
                                />
                            </div>
                            <div className="form-group">
                                <label>Metric</label>
                                <input
                                    type="number"
                                    className="form-input"
                                    value={newRoute.metric}
                                    onChange={e => setNewRoute({ ...newRoute, metric: e.target.value })}
                                />
                            </div>
                            <div className="form-group">
                                <label>Comment</label>
                                <input
                                    type="text"
                                    className="form-input"
                                    placeholder="Optional description"
                                    value={newRoute.comment}
                                    onChange={e => setNewRoute({ ...newRoute, comment: e.target.value })}
                                />
                            </div>
                        </div>
                        <div className="modal-footer">
                            <button type="button" className="btn btn-secondary" onClick={() => setShowModal(false)}>Cancel</button>
                            <button type="button" className="btn btn-primary" onClick={handleSubmit}>Add Route</button>
                        </div>
            </Modal>
        </div>
    );
};

export default Routing;
