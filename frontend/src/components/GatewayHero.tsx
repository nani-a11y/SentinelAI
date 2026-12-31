import { lazy, Suspense } from "react";
import { HeroFallbackEmblem } from "./HeroFallbackEmblem";

const LazyHeroGatewayCanvas = lazy(() => import("./HeroGatewayCanvas"));

interface GatewayHeroProps {
  onOpenSignIn: () => void;
}

export function GatewayHero({ onOpenSignIn }: GatewayHeroProps) {
  return (
    <div className="hero-page">
      <a href="#hero-main" className="skip-link">
        Skip to main content
      </a>

      <header className="hero-header">
        <a href="#hero-main" className="hero-brand" aria-label="SentinelAI Home">
          <svg
            className="hero-brand-icon"
            viewBox="0 0 32 32"
            width="24"
            height="24"
            fill="none"
            xmlns="http://www.w3.org/2000/svg"
            aria-hidden="true"
          >
            <rect
              x="1"
              y="1"
              width="30"
              height="30"
              rx="3"
              fill="#141413"
              stroke="#2c2c2a"
              strokeWidth="1.5"
            />
            <path
              d="M16 5.5L24.5 9.2V15.6C24.5 21.1 20.9 25.3 16 26.8C11.1 25.3 7.5 21.1 7.5 15.6V9.2L16 5.5Z"
              fill="#1d1e24"
              stroke="#e6dfd3"
              strokeWidth="1.8"
              strokeLinejoin="round"
            />
            <path
              d="M12.8 16.2L15.1 18.5L19.6 13.6"
              fill="none"
              stroke="#d8dde4"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
          <span className="hero-brand-wordmark">SentinelAI</span>
        </a>

        <nav className="hero-nav" aria-label="Primary navigation">
          <a href="#product" className="hero-nav-link">
            Product
          </a>
          <a href="#architecture" className="hero-nav-link">
            Architecture
          </a>
          <a href="#security" className="hero-nav-link">
            Security
          </a>
          <a href="/docs" className="hero-nav-link">
            Documentation
          </a>
          <button
            type="button"
            className="hero-nav-signin"
            onClick={onOpenSignIn}
          >
            Sign in
          </button>
        </nav>
      </header>

      <main id="hero-main" tabIndex={-1}>
        <section className="hero-gallery-section" aria-label="SentinelAI Security Gateway">
          <div className="hero-grid">
            <div className="hero-copy-col">
              <p className="hero-eyebrow">MCP SECURITY GATEWAY</p>
              <h1 className="hero-headline">
                SECURITY,
                <br />
                WITHIN BOUNDS.
              </h1>
              <p className="hero-subcopy">
                A controlled security boundary for AI agents and MCP tools.
              </p>
              <div className="hero-cta-row">
                <a href="#product" className="hero-btn hero-btn-primary">
                  Explore SentinelAI
                </a>
                <a href="#architecture" className="hero-btn hero-btn-secondary">
                  View architecture
                </a>
              </div>
            </div>

            <div className="hero-canvas-col">
              <Suspense
                fallback={
                  <div className="hero-stage">
                    <HeroFallbackEmblem />
                  </div>
                }
              >
                <LazyHeroGatewayCanvas />
              </Suspense>
            </div>
          </div>

          <ul className="hero-feature-strip" aria-label="Core gateway capabilities">
            <li className="hero-feature-item">
              <span className="hero-feature-icon" aria-hidden="true">
                <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                </svg>
              </span>
              <span className="hero-feature-label">MCP Gateway</span>
            </li>
            <li className="hero-feature-item">
              <span className="hero-feature-icon" aria-hidden="true">
                <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                  <rect x="3" y="11" width="18" height="11" rx="1" />
                  <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                </svg>
              </span>
              <span className="hero-feature-label">Policy Control</span>
            </li>
            <li className="hero-feature-item">
              <span className="hero-feature-icon" aria-hidden="true">
                <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                  <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
                </svg>
              </span>
              <span className="hero-feature-label">Threat Detection</span>
            </li>
          </ul>
        </section>

        <section id="product" className="hero-detail-section">
          <div className="hero-detail-grid">
            <div>
              <p className="hero-section-kicker">01 / PRODUCT</p>
              <h2 className="hero-section-title">Explicit Enforcement at the Tool Boundary</h2>
            </div>
            <p className="hero-section-body">
              SentinelAI mediates traffic between AI agents and upstream Model Context Protocol
              servers. Every tool invocation and resource read passes through authenticated
              identity verification, deterministic policy evaluation, and output secret inspection
              before reaching protected capabilities.
            </p>
          </div>
        </section>

        <section id="architecture" className="hero-detail-section">
          <div className="hero-detail-grid">
            <div>
              <p className="hero-section-kicker">02 / ARCHITECTURE</p>
              <h2 className="hero-section-title">Layered Runtime Inspection Pipeline</h2>
            </div>
            <div className="hero-arch-steps">
              <div className="hero-arch-card">
                <span className="hero-arch-index">01</span>
                <h3>Principal Verification</h3>
                <p>Server-signed owner sessions and registered agent bearer tokens.</p>
              </div>
              <div className="hero-arch-card">
                <span className="hero-arch-index">02</span>
                <h3>Threat Detection</h3>
                <p>Prompt injection, tool poisoning, and metadata drift inspection.</p>
              </div>
              <div className="hero-arch-card">
                <span className="hero-arch-index">03</span>
                <h3>Centralized Policy</h3>
                <p>Default-deny resource and action rules with step-up confirmation.</p>
              </div>
              <div className="hero-arch-card">
                <span className="hero-arch-index">04</span>
                <h3>Tamper-Evident Audit</h3>
                <p>Hash-chained security events and real-time operations console.</p>
              </div>
            </div>
          </div>
        </section>

        <section id="security" className="hero-detail-section">
          <div className="hero-detail-grid">
            <div>
              <p className="hero-section-kicker">03 / SECURITY</p>
              <h2 className="hero-section-title">Fail-Closed Controls and Upstream Isolation</h2>
            </div>
            <p className="hero-section-body">
              Upstream MCP endpoints are protected with SSRF filtering, DNS validation, disabled
              HTTP redirects, hardened stdio allowlists, and non-forwarded credentials. Sensitive
              operations require server-verified owner sudo or single-use agent confirmation tokens.
            </p>
          </div>
        </section>
      </main>

      <footer className="hero-footer">
        <span className="hero-footer-copy">SentinelAI Security Gateway</span>
        <div className="hero-footer-links">
          <a href="/dashboard">Security Dashboard</a>
          <a href="/privacy">Privacy Policy</a>
          <a href="/terms">Terms &amp; Conditions</a>
        </div>
      </footer>
    </div>
  );
}
