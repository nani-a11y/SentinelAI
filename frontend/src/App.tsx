import { useCallback, useState, type KeyboardEvent } from "react";
import { monitoringClient } from "./api/monitoringClient";
import { AlertsPanel } from "./components/AlertsPanel";
import { AuditExplorerPanel } from "./components/AuditExplorerPanel";
import { GatewayHero } from "./components/GatewayHero";
import { IntegrityPanel } from "./components/IntegrityPanel";
import { LoginPanel } from "./components/LoginPanel";
import { OverviewPanel } from "./components/OverviewPanel";

type TabId = "overview" | "explorer" | "alerts" | "integrity";

const TABS: Array<{ id: TabId; label: string }> = [
  { id: "overview", label: "Overview" },
  { id: "explorer", label: "Audit Explorer" },
  { id: "alerts", label: "Alert Management" },
  { id: "integrity", label: "Audit Integrity" },
];

export function App() {
  // Bearer token is stored strictly in React in-memory state (never localStorage/sessionStorage).
  const [token, setToken] = useState<string | null>(null);
  const [showSignIn, setShowSignIn] = useState(false);
  const [sessionMessage, setSessionMessage] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<TabId>("overview");

  const handleUnauthorized = useCallback(() => {
    setToken(null);
    setShowSignIn(true);
    setSessionMessage("Session expired or unauthorized. Please sign in again.");
  }, []);

  const handleSignOut = useCallback(() => {
    if (token) {
      void monitoringClient.logoutOwner(token).catch(() => {});
    }
    setToken(null);
    setShowSignIn(false);
    setSessionMessage(null);
  }, [token]);

  function handleTabKeyDown(e: KeyboardEvent<HTMLDivElement>) {
    const idx = TABS.findIndex((t) => t.id === activeTab);
    if (e.key === "ArrowRight") {
      e.preventDefault();
      setActiveTab(TABS[(idx + 1) % TABS.length].id);
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      setActiveTab(TABS[(idx - 1 + TABS.length) % TABS.length].id);
    }
  }

  if (!token) {
    if (!showSignIn) {
      return <GatewayHero onOpenSignIn={() => setShowSignIn(true)} />;
    }

    return (
      <div className="app-shell">
        <a href="#main-content" className="skip-link">
          Skip to main content
        </a>
        <main id="main-content" className="main-content">
          <LoginPanel
            onAuthenticated={(tok) => {
              setSessionMessage(null);
              setShowSignIn(false);
              setToken(tok);
            }}
            sessionMessage={sessionMessage}
            onBack={() => setShowSignIn(false)}
          />
        </main>
      </div>
    );
  }

  return (
    <div className="app-shell">
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>
      <header className="topbar">
        <div className="brand-group">
          <div className="brand-mark" aria-hidden="true">
            S
          </div>
          <div>
            <h1 className="brand-title">SentinelAI Security Operations</h1>
            <p className="brand-subtitle">MCP Gateway Monitoring &amp; Audit Console</p>
          </div>
        </div>
        <div className="topbar-actions">
          <span className="badge badge-ok">OWNER SESSION</span>
          <button type="button" className="btn" onClick={handleSignOut}>
            Sign Out
          </button>
        </div>
      </header>

      <nav
        className="nav-tabs"
        role="tablist"
        aria-label="Security console sections"
        onKeyDown={handleTabKeyDown}
      >
        {TABS.map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={activeTab === tab.id}
            className="nav-tab"
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </nav>

      <main id="main-content" className="main-content">
        {activeTab === "overview" && (
          <OverviewPanel token={token} onUnauthorized={handleUnauthorized} />
        )}
        {activeTab === "explorer" && (
          <AuditExplorerPanel token={token} onUnauthorized={handleUnauthorized} />
        )}
        {activeTab === "alerts" && (
          <AlertsPanel token={token} onUnauthorized={handleUnauthorized} />
        )}
        {activeTab === "integrity" && (
          <IntegrityPanel token={token} onUnauthorized={handleUnauthorized} />
        )}
      </main>
    </div>
  );
}

export default App;
