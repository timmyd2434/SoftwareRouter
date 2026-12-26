import React, { useState, useEffect, useRef, useCallback, Suspense, lazy } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import MainLayout from './components/layout/MainLayout';
import { API_ENDPOINTS, authFetch } from './apiConfig';
import { STORAGE_KEYS, removeStorageItem } from './utils/storage';
import Login from './pages/Login';
import SetupWizard from './components/SetupWizard';

const Dashboard = lazy(() => import('./pages/Dashboard'));
const Interfaces = lazy(() => import('./pages/Interfaces'));
const Firewall = lazy(() => import('./pages/Firewall'));
const TrafficControl = lazy(() => import('./pages/TrafficControl'));
const TrafficStats = lazy(() => import('./pages/TrafficStats'));
const Diagnostics = lazy(() => import('./pages/Diagnostics'));
const Services = lazy(() => import('./pages/Services'));
const DeviceTraffic = lazy(() => import('./pages/DeviceTraffic'));
const Security = lazy(() => import('./pages/Security'));
const ParentalControls = lazy(() => import('./pages/ParentalControls'));
const Settings = lazy(() => import('./pages/Settings'));
const RemoteAccess = lazy(() => import('./pages/RemoteAccess'));
const DNSAnalytics = lazy(() => import('./pages/DNSAnalytics'));
const PortForwarding = lazy(() => import('./pages/PortForwarding'));
const GuestAccess = lazy(() => import('./pages/GuestAccess'));
const DeviceAccess = lazy(() => import('./pages/DeviceAccess'));
const Routing = lazy(() => import('./pages/Routing'));
const MultiWAN = lazy(() => import('./pages/MultiWAN'));
const DynamicRouting = lazy(() => import('./pages/DynamicRouting'));
const AuditLogs = lazy(() => import('./pages/AuditLogs'));
const Clients = lazy(() => import('./pages/Clients'));
const WakeOnLAN = lazy(() => import('./pages/WakeOnLAN'));
const GeoBlocking = lazy(() => import('./pages/GeoBlocking'));
const Bonding = lazy(() => import('./pages/Bonding'));
const Scheduling = lazy(() => import('./pages/Scheduling'));
const Notifications = lazy(() => import('./pages/Notifications'));

// Tier 4: Session timeout configuration (30 minutes of inactivity)
const SESSION_TIMEOUT_MS = 30 * 60 * 1000; // 30 minutes

const PageLoader = () => (
  <div className="page-loader">
    Loading...
  </div>
);

function App() {
  // null = still probing the cookie session, true/false afterwards
  const [isAuthenticated, setIsAuthenticated] = useState(null);
  const lastActivityRef = useRef(0);
  const [showWizard, setShowWizard] = useState(false);

  const handleLogin = useCallback(() => {
    lastActivityRef.current = Date.now();
    setIsAuthenticated(true);
  }, []);

  // Probe the cookie session once on load (plain fetch: a 401 must not trigger a reload loop)
  useEffect(() => {
    fetch(API_ENDPOINTS.STATUS, { credentials: 'include' })
      .then(r => {
        if (r.ok) lastActivityRef.current = Date.now();
        setIsAuthenticated(r.ok);
      })
      .catch(() => setIsAuthenticated(false));
  }, []);

  const handleLogout = useCallback(async () => {
    try {
      await authFetch(API_ENDPOINTS.LOGOUT, {
        method: 'POST',
        skipAuthReload: true,
      });
    } catch {
      // Ignore network errors — clear local auth state regardless
    } finally {
      removeStorageItem(STORAGE_KEYS.USER);
      setIsAuthenticated(false);
    }
  }, []);

  // Tier 4: Track user activity via ref so input events never re-render App
  useEffect(() => {
    if (!isAuthenticated) return;

    lastActivityRef.current = Date.now();
    const activityEvents = ['mousedown', 'keydown', 'scroll', 'touchstart'];
    const resetActivity = () => {
      lastActivityRef.current = Date.now();
    };

    activityEvents.forEach(event => {
      document.addEventListener(event, resetActivity, { passive: true });
    });

    const timeoutCheck = setInterval(() => {
      if (Date.now() - lastActivityRef.current > SESSION_TIMEOUT_MS) {
        console.log('Session timed out due to inactivity');
        handleLogout();
      }
    }, 60000);

    return () => {
      activityEvents.forEach(event => {
        document.removeEventListener(event, resetActivity);
      });
      clearInterval(timeoutCheck);
    };
  }, [isAuthenticated, handleLogout]);

  // Tier 4: Check if setup wizard is needed (first boot with no WAN configured)
  useEffect(() => {
    if (isAuthenticated) {
      authFetch(API_ENDPOINTS.SYSTEM_NEEDS_SETUP, { skipAuthReload: true })
        .then(r => (r.ok ? r.json() : null))
        .then(data => {
          if (data && data.needs_setup) {
            setShowWizard(true);
          }
        })
        .catch(err => console.error('Failed to check setup status:', err));
    }
  }, [isAuthenticated]);

  if (isAuthenticated === null) {
    return null; // probing session
  }

  if (!isAuthenticated) {
    return <Login onLogin={handleLogin} />;
  }

  return (
    <Router>
      <SetupWizard
        show={showWizard}
        onComplete={() => {
          setShowWizard(false);
          window.location.reload();
        }}
      />
      <MainLayout onLogout={handleLogout}>
        <Suspense fallback={<PageLoader />}>
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/clients" element={<Clients />} />
            <Route path="/interfaces" element={<Interfaces />} />
            <Route path="/firewall" element={<Firewall />} />
            <Route path="/traffic" element={<TrafficControl />} />
            <Route path="/device-traffic" element={<DeviceTraffic />} />
            <Route path="/stats" element={<TrafficStats />} />
            <Route path="/diagnostics" element={<Diagnostics />} />
            <Route path="/security" element={<Security />} />
            <Route path="/remote-access" element={<RemoteAccess />} />
            <Route path="/services" element={<Services />} />
            <Route path="/dns-analytics" element={<DNSAnalytics />} />
            <Route path="/port-forwarding" element={<PortForwarding />} />
            <Route path="/guest-access" element={<GuestAccess />} />
            <Route path="/device-access" element={<DeviceAccess />} />
            <Route path="/routing" element={<Routing />} />
            <Route path="/multi-wan" element={<MultiWAN />} />
            <Route path="/dynamic-routing" element={<DynamicRouting />} />
            <Route path="/audit-logs" element={<AuditLogs />} />
            <Route path="/wake-on-lan" element={<WakeOnLAN />} />
            <Route path="/geoblocking" element={<GeoBlocking />} />
            <Route path="/bonding" element={<Bonding />} />
            <Route path="/scheduling" element={<Scheduling />} />
            <Route path="/notifications" element={<Notifications />} />
            <Route path="/parental-controls" element={<ParentalControls />} />
            <Route path="/settings" element={<Settings />} />
            <Route path="*" element={<Navigate to="/" />} />
          </Routes>
        </Suspense>
      </MainLayout>
    </Router>
  );
}

export default App;
