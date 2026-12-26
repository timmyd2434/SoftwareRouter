import React, { createContext, useCallback, useContext, useRef, useState } from 'react';
import { X } from 'lucide-react';
import ConfirmModal from './ConfirmModal';

const FeedbackContext = createContext(null);

let toastSeq = 0;

export const FeedbackProvider = ({ children }) => {
    const [confirmState, setConfirmState] = useState(null);
    const resolverRef = useRef(null);
    const [toasts, setToasts] = useState([]);

    const dismissToast = useCallback((id) => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
    }, []);

    const notify = useCallback((message, type = 'info', durationMs = 5000) => {
        const id = ++toastSeq;
        const text = typeof message === 'string' ? message : String(message || '');
        const normalizedType = type === 'error' ? 'danger' : type;
        setToasts((prev) => [...prev.slice(-4), { id, text, type: normalizedType }]);
        const ttl = normalizedType === 'danger' ? Math.max(durationMs, 8000) : durationMs;
        if (ttl > 0) {
            window.setTimeout(() => {
                setToasts((prev) => prev.filter((t) => t.id !== id));
            }, ttl);
        }
    }, []);

    const confirm = useCallback((options) => {
        const normalized = typeof options === 'string'
            ? { title: 'Confirm Action', message: options, confirmText: 'Confirm', cancelText: 'Cancel', danger: true }
            : {
                title: options?.title || 'Confirm Action',
                message: options?.message || '',
                confirmText: options?.confirmText || 'Confirm',
                cancelText: options?.cancelText || 'Cancel',
                danger: Boolean(options?.danger),
            };

        return new Promise((resolve) => {
            if (resolverRef.current) {
                resolverRef.current(false);
            }
            resolverRef.current = resolve;
            setConfirmState(normalized);
        });
    }, []);

    const settleConfirm = useCallback((accepted) => {
        const resolve = resolverRef.current;
        resolverRef.current = null;
        setConfirmState(null);
        if (resolve) resolve(accepted);
    }, []);

    return (
        <FeedbackContext.Provider value={{ confirm, notify }}>
            {children}

            <ConfirmModal
                isOpen={Boolean(confirmState)}
                title={confirmState?.title || 'Confirm Action'}
                message={confirmState?.message || ''}
                confirmText={confirmState?.confirmText || 'Confirm'}
                cancelText={confirmState?.cancelText || 'Cancel'}
                danger={Boolean(confirmState?.danger)}
                onConfirm={() => settleConfirm(true)}
                onCancel={() => settleConfirm(false)}
            />

            {toasts.length > 0 && (
                <div className="toast-stack" aria-live="polite" aria-relevant="additions">
                    {toasts.map((t) => (
                        <div
                            key={t.id}
                            role={t.type === 'danger' ? 'alert' : 'status'}
                            className={`alert alert-${t.type} toast-item`}
                        >
                            <span className="toast-text">{t.text}</span>
                            <button
                                type="button"
                                className="toast-close"
                                onClick={() => dismissToast(t.id)}
                                aria-label="Dismiss notification"
                            >
                                <X size={16} />
                            </button>
                        </div>
                    ))}
                </div>
            )}
        </FeedbackContext.Provider>
    );
};

// eslint-disable-next-line react-refresh/only-export-components
export const useConfirm = () => {
    const ctx = useContext(FeedbackContext);
    if (!ctx) throw new Error('useConfirm must be used within FeedbackProvider');
    return ctx.confirm;
};

// eslint-disable-next-line react-refresh/only-export-components
export const useNotify = () => {
    const ctx = useContext(FeedbackContext);
    if (!ctx) throw new Error('useNotify must be used within FeedbackProvider');
    return ctx.notify;
};
