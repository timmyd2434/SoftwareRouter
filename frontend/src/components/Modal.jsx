import React, { useEffect, useId, useRef } from 'react';

const SIZE_CLASSES = {
    sm: 'modal-sm',
    md: '',
    lg: 'modal-lg',
    xl: 'modal-xl',
};

/**
 * Shared modal built on the native <dialog> element.
 * Uses showModal() for top-layer rendering, inert page, focus containment,
 * Esc handling, and focus restoration back to the invoker.
 */
const Modal = ({
    isOpen,
    onClose,
    title,
    size = 'md',
    closedBy = 'any',
    showClose = true,
    closeLabel = 'Close',
    className = '',
    children,
}) => {
    const dialogRef = useRef(null);
    const pressedOutsideRef = useRef(false);
    const titleId = useId();
    const onCloseRef = useRef(onClose);

    useEffect(() => {
        onCloseRef.current = onClose;
    }, [onClose]);

    useEffect(() => {
        const dialog = dialogRef.current;
        if (!dialog) return;

        if (isOpen) {
            if (!dialog.open) {
                dialog.showModal();
            }
        } else if (dialog.open) {
            dialog.close();
        }
    }, [isOpen]);

    useEffect(() => {
        const dialog = dialogRef.current;
        if (!dialog) return;

        if (closedBy) {
            dialog.setAttribute('closedby', closedBy);
        }

        const handleClose = () => {
            dialog.returnValue = '';
            if (onCloseRef.current) onCloseRef.current();
        };

        const handleCancel = (e) => {
            if (closedBy === 'none') {
                e.preventDefault();
                return;
            }
            if (!onCloseRef.current) {
                e.preventDefault();
            }
        };

        dialog.addEventListener('close', handleClose);
        dialog.addEventListener('cancel', handleCancel);
        return () => {
            dialog.removeEventListener('close', handleClose);
            dialog.removeEventListener('cancel', handleCancel);
        };
    }, [closedBy]);

    // Fallback light-dismiss for browsers without native <dialog closedby="any"> (e.g., Safari)
    useEffect(() => {
        const dialog = dialogRef.current;
        if (!dialog || closedBy !== 'any' || 'closedBy' in HTMLDialogElement.prototype) {
            return;
        }

        const isOutside = (e) => {
            const rect = dialog.getBoundingClientRect();
            return (
                e.clientX < rect.left ||
                e.clientX > rect.right ||
                e.clientY < rect.top ||
                e.clientY > rect.bottom
            );
        };

        const onPointerDown = (e) => {
            pressedOutsideRef.current = isOutside(e);
        };

        const onPointerUp = (e) => {
            if (pressedOutsideRef.current && isOutside(e) && dialog.open) {
                dialog.close();
            }
            pressedOutsideRef.current = false;
        };

        dialog.addEventListener('pointerdown', onPointerDown);
        dialog.addEventListener('pointerup', onPointerUp);
        return () => {
            dialog.removeEventListener('pointerdown', onPointerDown);
            dialog.removeEventListener('pointerup', onPointerUp);
        };
    }, [closedBy]);

    if (!isOpen) return null;

    const sizeClass = SIZE_CLASSES[size] || '';
    const classes = ['modal-dialog', sizeClass, className].filter(Boolean).join(' ');

    return (
        <dialog
            ref={dialogRef}
            className={classes}
            aria-labelledby={title ? titleId : undefined}
        >
            {title && (
                <div className="modal-header">
                    <h2 id={titleId} className="modal-title">{title}</h2>
                    {showClose && onClose && (
                        <button
                            type="button"
                            className="modal-close"
                            onClick={onClose}
                            aria-label={closeLabel}
                        >
                            &times;
                        </button>
                    )}
                </div>
            )}
            {children}
        </dialog>
    );
};

export default Modal;
