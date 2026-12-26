import { useEffect, useRef } from 'react';

/**
 * Visibility-aware polling hook.
 * Pauses intervals when the browser tab is hidden, fires immediately when
 * enabled or when returning to foreground, and aborts in-flight work on cleanup.
 */
export function usePolling(callback, intervalMs, options = {}) {
    const { enabled = true, immediate = true } = options;
    const callbackRef = useRef(callback);

    useEffect(() => {
        callbackRef.current = callback;
    }, [callback]);

    useEffect(() => {
        if (!enabled || !intervalMs || intervalMs <= 0) return;

        let timerId = null;
        let controller = new AbortController();

        const run = () => {
            callbackRef.current(controller.signal);
        };

        const start = () => {
            if (timerId !== null) return;
            timerId = window.setInterval(run, intervalMs);
        };

        const stop = () => {
            if (timerId !== null) {
                window.clearInterval(timerId);
                timerId = null;
            }
        };

        const handleVisibilityChange = () => {
            if (document.hidden) {
                stop();
            } else {
                run();
                start();
            }
        };

        if (immediate) {
            run();
        }
        if (!document.hidden) {
            start();
        }

        document.addEventListener('visibilitychange', handleVisibilityChange);
        return () => {
            stop();
            controller.abort();
            document.removeEventListener('visibilitychange', handleVisibilityChange);
        };
    }, [intervalMs, enabled, immediate]);
}
