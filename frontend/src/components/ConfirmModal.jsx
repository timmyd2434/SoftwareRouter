import React from 'react';
import Modal from './Modal';

const ConfirmModal = ({
    isOpen,
    title,
    message,
    onConfirm,
    onCancel,
    confirmText = 'Confirm',
    cancelText = 'Cancel',
    danger = false
}) => {
    return (
        <Modal
            isOpen={isOpen}
            onClose={onCancel}
            title={title}
            size="sm"
            closedBy="any"
        >
            <div className="modal-body">
                <p>{message}</p>
            </div>
            <div className="modal-footer">
                <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={onCancel}
                    autoFocus={danger}
                >
                    {cancelText}
                </button>
                <button
                    type="button"
                    className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`}
                    onClick={onConfirm}
                    autoFocus={!danger}
                >
                    {confirmText}
                </button>
            </div>
        </Modal>
    );
};

export default ConfirmModal;
