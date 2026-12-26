import React from 'react';
import { Loader2, Copy, Download } from 'lucide-react';
import QRCode from 'react-qr-code';
import Modal from '../../components/Modal';

const RemoteAccessModals = ({
    showModal, setShowModal, newClientName, setNewClientName, generating, handleAddClient,
    showQR, setShowQR, copyToClipboard, handleDownload,
    showOvpnModal, setShowOvpnModal, newOvpnClientName, setNewOvpnClientName, handleAddOvpnClient,
}) => (
    <>
            {/* Modals (Server Only) */}
            <Modal
                isOpen={showModal}
                onClose={() => setShowModal(false)}
                title="Authorize New Peer"
                size="sm"
                closedBy="closerequest"
            >
                        <form className="modal-form" onSubmit={handleAddClient}>
                            <div className="modal-body">
                                <div className="form-group">
                                    <label>Device Name</label>
                                    <input className="form-input" type="text" autoFocus value={newClientName} onChange={e => setNewClientName(e.target.value)} required />
                                </div>
                            </div>
                            <div className="modal-footer">
                                <button type="button" className="btn btn-secondary" onClick={() => setShowModal(false)}>Cancel</button>
                                <button type="submit" className="btn btn-primary" disabled={generating}>{generating ? <Loader2 className="spin" /> : 'Generate'}</button>
                            </div>
                        </form>
            </Modal>
            <Modal
                isOpen={Boolean(showQR)}
                onClose={() => setShowQR(null)}
                title="Scan to Connect 📱"
                size="sm"
                closedBy="any"
                className="qr-modal"
            >
                        {showQR && (
                        <>
                        <div className="qr-container">
                            <QRCode value={showQR.config} size={256} />
                        </div>
                        <div className="qr-actions">
                            <button type="button" className="btn btn-secondary" onClick={() => copyToClipboard(showQR.config)}><Copy size={16} /> Copy</button>
                            <button type="button" className="btn btn-primary" onClick={() => handleDownload(showQR.name)}><Download size={16} /> Download</button>
                        </div>
                        </>
                        )}
            </Modal>
            <Modal
                isOpen={showOvpnModal}
                onClose={() => setShowOvpnModal(false)}
                title="Create OpenVPN Peer"
                size="sm"
                closedBy="closerequest"
            >
                        <form className="modal-form" onSubmit={handleAddOvpnClient}>
                            <div className="modal-body">
                                <div className="form-group">
                                    <label>Client Name (No spaces)</label>
                                    <input
                                        className="form-input"
                                        type="text"
                                        autoFocus
                                        placeholder="laptop-user"
                                        value={newOvpnClientName}
                                        onChange={e => setNewOvpnClientName(e.target.value.replace(/\s/g, ''))}
                                        required
                                    />
                                </div>
                            </div>
                            <div className="modal-footer">
                                <button type="button" className="btn btn-secondary" onClick={() => setShowOvpnModal(false)}>Cancel</button>
                                <button type="submit" className="btn btn-primary" disabled={generating}>{generating ? <Loader2 className="spin" /> : 'Generate Cert'}</button>
                            </div>
                        </form>
            </Modal>
    </>
);

export default RemoteAccessModals;
