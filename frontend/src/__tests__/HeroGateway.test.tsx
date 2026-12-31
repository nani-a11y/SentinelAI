import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { GatewayHero } from "../components/GatewayHero";

describe("SentinelAI 3D Gateway Hero", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("renders editorial typography, navigation, CTAs, and feature strip", () => {
    render(<GatewayHero onOpenSignIn={vi.fn()} />);

    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      /SECURITY,\s*WITHIN BOUNDS\./i,
    );
    expect(
      screen.getByText("A controlled security boundary for AI agents and MCP tools."),
    ).toBeInTheDocument();

    expect(screen.getByRole("link", { name: "Product" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Architecture" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Security" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Documentation" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Sign in" })).toBeInTheDocument();

    expect(screen.getByRole("link", { name: "Explore SentinelAI" })).toHaveAttribute(
      "href",
      "#product",
    );
    expect(screen.getByRole("link", { name: "View architecture" })).toHaveAttribute(
      "href",
      "#architecture",
    );

    const featureStrip = screen.getByLabelText("Core gateway capabilities");
    expect(within(featureStrip).getByText("MCP Gateway")).toBeInTheDocument();
    expect(within(featureStrip).getByText("Policy Control")).toBeInTheDocument();
    expect(within(featureStrip).getByText("Threat Detection")).toBeInTheDocument();
  });

  it("falls back gracefully when WebGL is unavailable and cleans up on unmount", async () => {
    const { unmount } = render(<GatewayHero onOpenSignIn={vi.fn()} />);
    expect(await screen.findByTestId("hero-webgl-fallback")).toBeInTheDocument();
    expect(() => unmount()).not.toThrow();
  });

  it("respects prefers-reduced-motion without errors", () => {
    vi.stubGlobal(
      "matchMedia",
      vi.fn().mockImplementation((query: string) => ({
        matches: query === "(prefers-reduced-motion: reduce)",
        media: query,
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
      })),
    );

    render(<GatewayHero onOpenSignIn={vi.fn()} />);
    expect(screen.getByRole("heading", { level: 1 })).toBeInTheDocument();
  });

  it("transitions between public hero and owner sign-in panel", () => {
    render(<App />);
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      /SECURITY,\s*WITHIN BOUNDS\./i,
    );

    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(screen.getByLabelText("Owner Password")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Back to overview" }));
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent(
      /SECURITY,\s*WITHIN BOUNDS\./i,
    );
  });
});
