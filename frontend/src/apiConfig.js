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
let csrfToken = null;

export const getCSRFToken = async () => {
    if (csrfToken) return csrfToken;

    try {
        const response = await fetch(`${API_BASE_URL}/api/csrf-token`, {
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' }
        });

        if (response.ok) {
            const data = await response.json();
            csrfToken = data.token;
            return csrfToken;
        }
    } catch (error) {
        console.error('Failed to fetch CSRF token:', error);
    }

    return null;
};

export const clearCSRFToken = () => { csrfToken = null; };

export const authFetch = async (url, options = {}) => {
    let headers = { ...options.headers };

    if (!(options.body instanceof FormData)) {
        headers['Content-Type'] = 'application/json';
    }

    // Add CSRF token for state-changing operations
    const isStateChanging = options.method && ['POST', 'PUT', 'DELETE'].includes(options.method.toUpperCase());
    if (isStateChanging) {
        const csrf = await getCSRFToken();
        if (csrf) {
            headers['X-CSRF-Token'] = csrf;
        }
    }

    let response = await fetch(url, { ...options, headers, credentials: 'include' });

    // If 403 Forbidden and it's a state-changing operation, CSRF token might have expired.
    // Try to clear cached token, fetch a new one, and retry once.
    if (response.status === 403 && isStateChanging) {
        csrfToken = null;
        const freshCsrf = await getCSRFToken();
        if (freshCsrf) {
            headers['X-CSRF-Token'] = freshCsrf;
            response = await fetch(url, { ...options, headers, credentials: 'include' });
        }
    }

    // Server consumes CSRF tokens on use (single-use): never replay one.
    if (isStateChanging) {
        csrfToken = null;
    }

    if (response.status === 401) {
        localStorage.removeItem('sr_user');
        csrfToken = null;
        window.location.reload(); // App re-probes the session and shows the login page
    }

    return response;
};

export const API_ENDPOINTS = {
    LOGIN: `${API_BASE_URL}/api/login`,
    CSRF_TOKEN: `${API_BASE_URL}/api/csrf-token`,
    UPDATE_CREDS: `${API_BASE_URL}/api/auth/update-credentials`,
    CONFIG: `${API_BASE_URL}/api/config`,
    STATUS: `${API_BASE_URL}/api/status`,
    INTERFACES: `${API_BASE_URL}/api/interfaces`,
    INTERFACE_STATE: `${API_BASE_URL}/api/interfaces/state`,
    INTERFACE_IP: `${API_BASE_URL}/api/interfaces/ip`,
    INTERFACE_VLAN: `${API_BASE_URL}/api/interfaces/vlan`,
    INTERFACE_METADATA: `${API_BASE_URL}/api/interfaces/metadata`,
    INTERFACE_LABEL: `${API_BASE_URL}/api/interfaces/label`,
    FIREWALL: `${API_BASE_URL}/api/firewall`,
    FIREWALL_ALIASES: `${API_BASE_URL}/api/firewall/aliases`,
    FIREWALL_STATUS: `${API_BASE_URL}/api/firewall/status`,
    FIREWALL_TOGGLE: `${API_BASE_URL}/api/firewall/toggle`,
    FIREWALL_CLEANUP: `${API_BASE_URL}/api/firewall/cleanup`,
    BACKUP_DELETE: `${API_BASE_URL}/api/backup/delete`,
    UPDATE_STATUS: `${API_BASE_URL}/api/system/update/status`,
    UPDATE_APPLY: `${API_BASE_URL}/api/system/update/apply`,
    SERVICES: `${API_BASE_URL}/api/services`,
    SERVICES_CONTROL: `${API_BASE_URL}/api/services/control`,
    WOL_WAKE: `${API_BASE_URL}/api/wol/wake`,
    WOL_DEVICES: `${API_BASE_URL}/api/wol/devices`,
    GEOBLOCKING_CONFIG: `${API_BASE_URL}/api/geoblocking/config`,
    GEOBLOCKING_DOWNLOAD: `${API_BASE_URL}/api/geoblocking/download`,
    TRAFFIC_STATS: `${API_BASE_URL}/api/traffic/stats`,
    TRAFFIC_HISTORY: `${API_BASE_URL}/api/traffic/history`,
    TRAFFIC_CONNECTIONS: `${API_BASE_URL}/api/traffic/connections`,
    SECURITY_ALERTS: `${API_BASE_URL}/api/security/suricata/alerts`,
    SECURITY_DECISIONS: `${API_BASE_URL}/api/security/crowdsec/decisions`,
    SECURITY_STATS: `${API_BASE_URL}/api/security/stats`,
    VPN_CLIENTS: `${API_BASE_URL}/api/vpn/clients`,
    VPN_DOWNLOAD: `${API_BASE_URL}/api/vpn/download`,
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


