import { defineConfig } from "vitepress";

export default defineConfig({
  title: "SentinelAI",
  description:
    "Context-Aware Runtime Policy Enforcement and Tool-Poisoning Defense for MCP AI Agents.",
  base: process.env.DOCS_BASE || "/",
  appearance: "dark",
  cleanUrls: true,
  ignoreDeadLinks: false,
  markdown: {
    html: false,
  },
  themeConfig: {
    siteTitle: "SentinelAI Docs",
    search: {
      provider: "local",
    },
    outline: {
      level: [2, 3],
    },
    nav: [
      { text: "Overview", link: "/" },
      { text: "Getting Started", link: "/getting-started" },
      { text: "Security & Policy", link: "/security-model" },
      { text: "API Reference", link: "/api-reference" },
      { text: "GitHub", link: "https://github.com/nani-a11y/SentinelAI" },
    ],
    sidebar: [
      {
        text: "Start",
        items: [
          { text: "Introduction", link: "/" },
          { text: "Getting Started", link: "/getting-started" },
          { text: "System Architecture", link: "/architecture" },
        ],
      },
      {
        text: "Core Security",
        items: [
          { text: "Security Model", link: "/security-model" },
          { text: "Centralized Policy Engine", link: "/policy-engine" },
          { text: "Threat Detection Intelligence", link: "/threat-detection" },
        ],
      },
      {
        text: "Integrations & Operations",
        items: [
          { text: "Agent Integration (MCP)", link: "/agent-integration" },
          { text: "Security Monitoring & Audit", link: "/monitoring-audit" },
          { text: "Web Security Dashboard", link: "/web-dashboard" },
          { text: "Backup & Recovery", link: "/backup-recovery" },
        ],
      },
      {
        text: "Reference & Project",
        items: [
          { text: "API Reference", link: "/api-reference" },
          { text: "Development Guide", link: "/development" },
          { text: "Troubleshooting", link: "/troubleshooting" },
          { text: "Project Governance", link: "/governance" },
        ],
      },
    ],
    socialLinks: [
      { icon: "github", link: "https://github.com/nani-a11y/SentinelAI" },
    ],
    footer: {
      message: "Released under the MIT License.",
      copyright: "SentinelAI Security Project",
    },
  },
});
