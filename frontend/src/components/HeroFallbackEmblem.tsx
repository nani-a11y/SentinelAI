export function HeroFallbackEmblem() {
  return (
    <div
      className="hero-webgl-fallback"
      role="img"
      aria-label="SentinelAI architectural shield emblem"
      data-testid="hero-webgl-fallback"
    >
      <svg
        viewBox="0 0 320 380"
        width="300"
        height="356"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
      >
        <rect x="64" y="300" width="192" height="44" fill="#1f2024" />
        <rect x="46" y="344" width="228" height="16" fill="#17181b" />
        <path
          d="M160 36L248 74V152C248 214 210 264 160 282C110 264 72 214 72 152V74L160 36Z"
          fill="#181a1f"
          stroke="#2b2e36"
          strokeWidth="8"
          strokeLinejoin="round"
        />
        <path
          d="M160 58L228 88V150C228 200 198 242 160 258C122 242 92 200 92 150V88L160 58Z"
          fill="#111216"
          stroke="#323640"
          strokeWidth="2"
        />
        <ellipse
          cx="160"
          cy="160"
          rx="132"
          ry="42"
          transform="rotate(-24 160 160)"
          stroke="#d8dde4"
          strokeWidth="12"
        />
      </svg>
    </div>
  );
}
