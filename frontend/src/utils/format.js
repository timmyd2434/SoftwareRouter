export const formatBytes = (bytes) => {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(Math.floor(Math.log(bytes) / Math.log(k)), sizes.length - 1);
    return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
};

export const formatRate = (bytesPerSec) => {
    const bps = (bytesPerSec || 0) * 8;
    if (!bps) return '0 bps';
    const k = 1000;
    const sizes = ['bps', 'Kbps', 'Mbps', 'Gbps'];
    const i = Math.min(Math.floor(Math.log(bps) / Math.log(k)), sizes.length - 1);
    return `${parseFloat((bps / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
};

export const formatMACInput = (value) => {
    const cleaned = (value || '').replace(/[^0-9A-Fa-f]/g, '');
    let formatted = '';
    for (let i = 0; i < cleaned.length && i < 12; i++) {
        if (i > 0 && i % 2 === 0) formatted += ':';
        formatted += cleaned[i];
    }
    return formatted.toUpperCase();
};

export const getSeverityLabel = (severity) => {
    switch (severity) {
        case 1: return 'HIGH';
        case 2: return 'MEDIUM';
        case 3: return 'LOW';
        default: return 'INFO';
    }
};

export const toggleListItem = (list, item) => (
    list.includes(item) ? list.filter((x) => x !== item) : [...list, item]
);

export const downloadBlob = (blob, filename) => {
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
};

export const copyToClipboard = async (text) => {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
        return false;
    }
    try {
        await navigator.clipboard.writeText(text);
        return true;
    } catch {
        return false;
    }
};
