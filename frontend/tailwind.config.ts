import type { Config } from "tailwindcss";

/**
 * Mirrors the Figma variables collection "AgentSentinel Tokens" (docs/dashboard-design-system.md §2).
 * Keep the two in sync: change a value here only together with Figma.
 */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    colors: {
      transparent: "transparent",
      current: "currentColor",
      bg: {
        canvas: "#0B0D0E",
        sidebar: "#0E1012",
        surface: "#131618",
        raised: "#1A1E21",
      },
      border: {
        subtle: "#22272B",
        strong: "#2E353A",
      },
      text: {
        primary: "#E6EBED",
        secondary: "#9BA5AB",
        muted: "#626C72",
      },
      accent: {
        teal: "#1FC7A8",
        "teal-soft": "#0E3B35",
        green: "#3DC95C",
        "green-soft": "rgba(61, 201, 92, 0.15)",
      },
      severity: {
        critical: "#E5484D",
        high: "#F2703A",
        medium: "#F2B23A",
        low: "#E3D35A",
        info: "#5B9BD5",
        "critical-soft": "rgba(229, 72, 77, 0.14)",
        "high-soft": "rgba(242, 112, 58, 0.14)",
        "medium-soft": "rgba(242, 178, 58, 0.14)",
        "low-soft": "rgba(227, 211, 90, 0.14)",
        "info-soft": "rgba(91, 155, 213, 0.14)",
        "critical-line": "rgba(229, 72, 77, 0.4)",
      },
    },
    fontFamily: {
      sans: ["Barlow", "system-ui", "sans-serif"],
      mono: ["JetBrains Mono", "ui-monospace", "monospace"],
    },
    fontSize: {
      display: ["32px", { lineHeight: "36px", fontWeight: "600" }],
      metric: ["24px", { lineHeight: "28px", fontWeight: "600" }],
      title: ["20px", { lineHeight: "28px", fontWeight: "600" }],
      "card-title": ["14px", { lineHeight: "20px", fontWeight: "600" }],
      body: ["13px", { lineHeight: "18px" }],
      label: ["12px", { lineHeight: "16px", fontWeight: "500" }],
      caption: ["11px", { lineHeight: "14px" }],
      mono: ["12px", { lineHeight: "16px" }],
    },
    borderRadius: {
      none: "0",
      badge: "4px",
      card: "6px",
      pill: "999px",
    },
    boxShadow: { none: "none" },
    extend: {
      spacing: {
        sidebar: "84px",
        header: "64px",
      },
    },
  },
  plugins: [],
} satisfies Config;
