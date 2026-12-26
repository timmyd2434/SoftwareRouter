import { STORAGE_KEYS, removeStorageItem } from './utils/storage';

// frontend/src/apiConfig.js

// This helper automatically determines the backend API URL.
// If you are accessing the UI via http://192.168.1.50:5173, 
// it will set the API base to http://192.168.1.50:8080.

const getApiBaseUrl = () => {
    if (typeof window !== 'undefined') {
        const hostname = window.location.hostname;
        const port = window.location.port;

        // If we are running on port 5173 (Vite dev), use the backend port 443 (HTTPS)
        // Vite proxy handles the self-signed cert (secure: false in vite.config.js)
        if (port === '5173') {
            return `https://${hostname}:443`;
        }

        // Return blank for relative paths or current origin
        return `${window.location.protocol}//${window.location.host}`;
    }
    return 'http://localhost:80';
};

export const API_BASE_URL = getApiBaseUrl();

// CSRF Token Management
// The session lives in an HttpOnly, Secure, SameSite=Strict cookie set by the
// server; JavaScript never sees or stores it (nothing in localStorage), so an XSS
// bug can no longer exfiltrate the session token.
// Server CSRF tokens are single-use, so fetch a fresh token per mutating request
// to avoid collisions between concurrent POST/PUT/DELETE calls.

export const getCSRFToken = async () => {
    try {
        const response = await fetch(`${API_BASE_URL}/api/csrf-token`, {
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' }
        });

        if (response.ok) {
            const data = await response.json();
            return data.token || null;
        }
    } catch (error) {
        console.error('Failed to fetch CSRF token:', error);
    }

    return null;
};

// Safely extract a user-facing error message from JSON or plain-text API errors,
// avoiding dumping raw HTML error pages into the UI.
export const readApiError = async (response, fallback = 'Request failed') => {
    try {
        const text = (await response.text()).trim();
        if (!text) return fallback;
        try {
            const json = JSON.parse(text);
            return json.message || json.error || fallback;
        } catch {
            if (/^<!doctype\b|^<html\b/i.test(text)) {
                return fallback;
            }
            return text.length > 300 ? `${text.slice(0, 300)}...` : text;
        }
    } catch {
        return fallback;
    }
};

export const authFetch = async (url, options = {}) => {
    const { skipAuthReload = false, ...fetchOptions } = options;
    const headers = { ...fetchOptions.headers };

    if (!(fetchOptions.body instanceof FormData) && !headers['Content-Type']) {
        headers['Content-Type'] = 'application/json';
    }

    // Add a fresh single-use CSRF token for state-changing operations
    const method = (fetchOptions.method || 'GET').toUpperCase();
    const isStateChanging = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);
    if (isStateChanging) {
        const csrf = await getCSRFToken();
        if (csrf) {
            headers['X-CSRF-Token'] = csrf;
        }
    }

    let response = await fetch(url, { ...fetchOptions, headers, credentials: 'include' });

    // If 403 Forbidden on a state-changing call, retry once with a fresh token.
    if (response.status === 403 && isStateChanging) {
        const freshCsrf = await getCSRFToken();
        if (freshCsrf) {
            headers['X-CSRF-Token'] = freshCsrf;
            response = await fetch(url, { ...fetchOptions, headers, credentials: 'include' });
        }
    }

    if (response.status === 401 && !skipAuthReload) {
        removeStorageItem(STORAGE_KEYS.USER);
        window.location.reload(); // App re-probes the session and shows the login page
    }

    return response;
};

export const apiRequest = async (url, options = {}, fallback = 'Request failed') => {
    const response = await authFetch(url, options);
    if (!response.ok) {
        throw new Error(await readApiError(response, fallback));
    }
    const contentType = response.headers.get('content-type') || '';
    if (response.status === 204 || !contentType.includes('application/json')) {
        return null;
    }
    return response.json();
};

export const API_ENDPOINTS = {
    LOGIN: `${API_BASE_URL}/api/login`,
    LOGOUT: `${API_BASE_URL}/api/logout`,
    CSRF_TOKEN: `${API_BASE_URL}/api/csrf-token`,
    UPDATE_CREDS: `${API_BASE_URL}/api/auth/update-credentials`,
    CONFIG: `${API_BASE_URL}/api/config`,
    STATUS: `${API_BASE_URL}/api/status`,
    SYSTEM_NEEDS_SETUP: `${API_BASE_URL}/api/system/needs-setup`,
    SYSTEM_LOCKDOWN: `${API_BASE_URL}/api/system/lockdown`,
    SYSTEM_LOGS: `${API_BASE_URL}/api/system/logs`,
    INTERFACES: `${API_BASE_URL}/api/interfaces`,
    INTERFACE_STATE: `${API_BASE_URL}/api/interfaces/state`,
    INTERFACE_IP: `${API_BASE_URL}/api/interfaces/ip`,
    INTERFACE_VLAN: `${API_BASE_URL}/api/interfaces/vlan`,
    INTERFACE_METADATA: `${API_BASE_URL}/api/interfaces/metadata`,
    INTERFACE_METADATA_BULK: `${API_BASE_URL}/api/interface/metadata/bulk`,
    INTERFACE_LABEL: `${API_BASE_URL}/api/interfaces/label`,
    NETWORK_CHECKPOINT: `${API_BASE_URL}/api/network/checkpoint`,
    NETWORK_CONFIRM: `${API_BASE_URL}/api/network/confirm`,
    NETWORK_ROLLBACK: `${API_BASE_URL}/api/network/rollback`,
    FIREWALL: `${API_BASE_URL}/api/firewall`,
    FIREWALL_ALIASES: `${API_BASE_URL}/api/firewall/aliases`,
    FIREWALL_STATUS: `${API_BASE_URL}/api/firewall/status`,
    FIREWALL_TOGGLE: `${API_BASE_URL}/api/firewall/toggle`,
    FIREWALL_CLEANUP: `${API_BASE_URL}/api/firewall/cleanup`,
    BACKUP_LIST: `${API_BASE_URL}/api/backup/list`,
    BACKUP_CREATE: `${API_BASE_URL}/api/backup/create`,
    BACKUP_RESTORE: `${API_BASE_URL}/api/backup/restore`,
    BACKUP_RESTORE_LOCAL: `${API_BASE_URL}/api/backup/restore-local`,
    BACKUP_DELETE: `${API_BASE_URL}/api/backup/delete`,
    UPDATE_STATUS: `${API_BASE_URL}/api/system/update/status`,
    UPDATE_APPLY: `${API_BASE_URL}/api/system/update/apply`,
    SESSIONS: `${API_BASE_URL}/api/sessions`,
    SERVICES: `${API_BASE_URL}/api/services`,
    SERVICES_CONTROL: `${API_BASE_URL}/api/services/control`,
    UPNP_CONFIG: `${API_BASE_URL}/api/upnp/config`,
    WOL_WAKE: `${API_BASE_URL}/api/wol/wake`,
    WOL_DEVICES: `${API_BASE_URL}/api/wol/devices`,
    GEOBLOCKING_CONFIG: `${API_BASE_URL}/api/geoblocking/config`,
    GEOBLOCKING_DOWNLOAD: `${API_BASE_URL}/api/geoblocking/download`,
    TRAFFIC_STATS: `${API_BASE_URL}/api/traffic/stats`,
    TRAFFIC_HISTORY: `${API_BASE_URL}/api/traffic/history`,
    TRAFFIC_CONNECTIONS: `${API_BASE_URL}/api/traffic/connections`,
    TRAFFIC_DEVICES: `${API_BASE_URL}/api/traffic/devices`,
    QOS: `${API_BASE_URL}/api/qos`,
    AUDIT_LOGS: `${API_BASE_URL}/api/audit/logs`,
    DEVICES_META: `${API_BASE_URL}/api/devices/meta`,
    DIAGNOSTICS_TCPDUMP: `${API_BASE_URL}/api/diagnostics/tcpdump`,
    DIAGNOSTICS_SPEEDTEST: `${API_BASE_URL}/api/diagnostics/speedtest`,
    DIAGNOSTICS_SPEEDTEST_HISTORY: `${API_BASE_URL}/api/diagnostics/speedtest/history`,
    DIAGNOSTICS_TOOL: (tool) => `${API_BASE_URL}/api/tools/${encodeURIComponent(tool)}`,
    ROUTING_DYNAMIC: `${API_BASE_URL}/api/routing/dynamic`,
    ROUTES: `${API_BASE_URL}/api/routes`,
    WAN: `${API_BASE_URL}/api/wan`,
    DDNS_CONFIG: `${API_BASE_URL}/api/ddns/config`,
    DDNS_VERIFY: `${API_BASE_URL}/api/ddns/verify`,
    DDNS_SYNC: `${API_BASE_URL}/api/ddns/sync`,
    SECURITY_ALERTS: `${API_BASE_URL}/api/security/suricata/alerts`,
    SECURITY_DECISIONS: `${API_BASE_URL}/api/security/crowdsec/decisions`,
    SECURITY_STATS: `${API_BASE_URL}/api/security/stats`,
    VPN_CLIENTS: `${API_BASE_URL}/api/vpn/clients`,
    VPN_DOWNLOAD: `${API_BASE_URL}/api/vpn/download`,
    VPN_ENDPOINT: `${API_BASE_URL}/api/vpn/endpoint`,
    DNS_STATS: `${API_BASE_URL}/api/dns/stats`,
    DHCP_CONFIG: `${API_BASE_URL}/api/dhcp/config`,
    DHCP_LEASES: `${API_BASE_URL}/api/dhcp/leases`,
    VPN_CLIENT_STATUS: `${API_BASE_URL}/api/vpn/client/status`,
    VPN_CLIENT_CONFIG: `${API_BASE_URL}/api/vpn/client/config`,
    VPN_CLIENT_CONTROL: `${API_BASE_URL}/api/vpn/client/control`,
    VPN_CLIENT_POLICIES: `${API_BASE_URL}/api/vpn/client/policies`,
    OVPN_SERVER_STATUS: `${API_BASE_URL}/api/vpn/server-openvpn/status`,
    OVPN_SERVER_SETUP: `${API_BASE_URL}/api/vpn/server-openvpn/setup`,
    OVPN_SERVER_CLIENTS: `${API_BASE_URL}/api/vpn/server-openvpn/clients`,
    OVPN_SERVER_DOWNLOAD: `${API_BASE_URL}/api/vpn/server-openvpn/download`,
    PORT_FORWARDING: `${API_BASE_URL}/api/port-forwarding`,
    GUEST_ACCESS: `${API_BASE_URL}/api/guest-access`,
    GUEST_ACCESS_SETTINGS: `${API_BASE_URL}/api/guest-access/settings`,
    DEVICE_ACCESS: `${API_BASE_URL}/api/device-access`,
    DEVICE_ACCESS_RULES: `${API_BASE_URL}/api/device-access/rules`,
    DEVICE_ACCESS_CANDIDATES: `${API_BASE_URL}/api/device-access/candidates`,
    DEVICE_ACCESS_LEARN: `${API_BASE_URL}/api/device-access/learn`,
    DEVICE_ACCESS_WAKE: `${API_BASE_URL}/api/device-access/wake`,
    SETTINGS: `${API_BASE_URL}/api/settings`,
    NETWORK_CLIENTS: `${API_BASE_URL}/api/network/clients`,
    DHCP_STATIC: `${API_BASE_URL}/api/dhcp/static`,
    BRIDGES: `${API_BASE_URL}/api/bridges`,
    BRIDGE_MEMBER: `${API_BASE_URL}/api/bridges/member`,
    CONFIGURE_IPV6: `${API_BASE_URL}/api/interfaces/ipv6`, // IPv6 address configuration
    RA_CONFIG: `${API_BASE_URL}/api/ra/config`, // Router Advertisement configuration
    RA_STATUS: `${API_BASE_URL}/api/ra/status`, // Router Advertisement status
    BONDS: `${API_BASE_URL}/api/bonds`,
    BOND_MEMBER: `${API_BASE_URL}/api/bonds/member`,
    SCHEDULES: `${API_BASE_URL}/api/schedules`,
    SURICATA_IPS: `${API_BASE_URL}/api/suricata/ips`,
    SURICATA_APP_CONTROL: `${API_BASE_URL}/api/suricata/app-control`,
};


