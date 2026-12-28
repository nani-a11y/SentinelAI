---
layout: home

hero:
  name: "SentinelAI"
  text: "Runtime Policy & Tool-Poisoning Defense for MCP AI Agents"
  tagline: "Context-aware security gateway enforcing authentication, threat detection, deterministic policy evaluation, and tamper-evident audit logging for MCP traffic routed through SentinelAI."
  actions:
    - theme: brand
      text: Get Started
      link: /getting-started
    - theme: alt
      text: System Architecture
      link: /architecture
    - theme: alt
      text: API Reference
      link: /api-reference

features:
  - title: MCP Security Gateway & Proxy
    details: Exposes Streamable HTTP at /mcp and proxies registered upstream MCP servers with SSRF protection, DNS pinning, redirect blocking, and hardened stdio allowlists.
  - title: Threat Detection Intelligence
    details: Deterministic rule and contextual inspection for tool poisoning, prompt injection, dangerous arguments, metadata drift, and secret exfiltration.
  - title: Centralized Policy Engine
    details: Default-deny policy evaluation with non-overridable authentication, threat, and step-up approval invariants.
  - title: Security Monitoring & Console
    details: Hash-chained JSONL audit logs, deterministic alerting, and an owner-authenticated Security Operations Console at /console/.
---

## What is SentinelAI?

SentinelAI is an open-source FastAPI security gateway and MCP (Model Context Protocol) proxy designed to protect AI agent workflows from prompt injection, MCP tool poisoning, unauthorized credential exfiltration, and unsafe tool arguments.

## Problem Statement

Modern AI agents connect to external tools and data sources through MCP servers. Without a runtime security boundary:

- Untrusted MCP tool descriptions and schemas can embed hidden instructions (**tool poisoning** or **rug-pull metadata drift**).
- External documents and tool outputs can carry **indirect prompt injections**.
- Agents can be tricked into forwarding credentials or invoking sensitive operations without explicit human approval.

## Scope & Trust Boundary

> **Important:** SentinelAI protects **only** LLM proxy and MCP traffic routed through SentinelAI (`/v1/chat/completions`, `/v1/tools/authorize`, `/v1/security/*`, and `/mcp/`). It does **not** automatically intercept out-of-band agent conversations or direct connections to unproxied MCP servers.

## Capability Status

| Capability | Status | Details |
|---|---|---|
| MCP Gateway & Upstream Proxy | `Implemented` | Streamable HTTP `/mcp/`, SSRF/DNS pinning, hardened `stdio` allowlist |
| Threat Detection Intelligence | `Implemented` | Deterministic rules (`TP-*`, `PI-*`, `ARG-*`, `BEH-*`) |
| Centralized Policy Engine | `Implemented` | Default-deny `PolicySet` (`schema_version: "1.0"`), strict precedence |
| Agent Integration Layer | `Implemented` | `GenericMCPAgentClient`, `/v1/agents*` lifecycle, owner-only registration |
| Security Monitoring & Audit | `Implemented` | SHA-256 hash-chained JSONL log, deterministic `MON-*` alerts |
| Web Security Dashboard | `Implemented` | React Console (`/console/`) + built-in `/dashboard` |
| Optional Local ML Classifier | `Optional` | `LocalModelThreatClassifier` interface (`ml_enabled=False` by default) |
| LangChain Tool Adapter | `Optional` | Dependency-free `LangChainToolAdapter` over `GenericMCPAgentClient` |
| External WORM / KMS Log Signing | `Planned/Deferred` | Current audit chain uses local SHA-256 tamper-evidence |
| Multi-Worker Shared DB State | `Planned/Deferred` | Auth, PolicyRegistry, and Monitoring are currently in-memory / local JSONL |
