/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        np: {
          bg: "#0b0f14",
          surface: "#111720",
          elevated: "#161e29",
          border: "#232e3c",
          text: "#e5ecf4",
          muted: "#8b9bb0",
          accent: "#38bdf8",
        },
      },
    },
  },
  plugins: [],
};
