import type { Config } from "tailwindcss";

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        proton: {
          bg: "#0e0f17",
          surface: "#161824",
          card: "#1c1f2e",
          border: "#2a2e42",
          accent: "#6d4aff",
          accentHover: "#7e5eff",
        },
      },
    },
  },
  plugins: [],
} satisfies Config;
