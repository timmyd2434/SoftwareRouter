export const STORAGE_KEYS = {
    USER: 'sr_user',
    THEME: 'sr_theme',
    UNIFI_URL: 'sr_unifi_url',
    SIDEBAR_COLLAPSED: 'sr_sidebar_collapsed',
};

export const getStorageItem = (key, fallback = null) => {
    try {
        const value = localStorage.getItem(key);
        return value !== null ? value : fallback;
    } catch {
        return fallback;
    }
};

export const setStorageItem = (key, value) => {
    try {
        localStorage.setItem(key, value);
    } catch {
        // Ignore storage quota or privacy-mode errors
    }
};

export const removeStorageItem = (key) => {
    try {
        localStorage.removeItem(key);
    } catch {
        // Ignore storage errors
    }
};

// Defense-in-depth scheme check for external URLs loaded from storage/API.
export const sanitizeHttpUrl = (raw) => {
    if (!raw || typeof raw !== 'string') return '';
    const trimmed = raw.trim();
    if (!trimmed) return '';
    try {
        const parsed = new URL(trimmed);
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
            return parsed.href;
        }
    } catch {
        return '';
    }
    return '';
};
