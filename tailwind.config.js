/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        soc: {
          bg: '#000000',
          surface: '#09090b',
          card: '#121215',
          elevated: '#18181b',
          border: '#27272a',
          subtle: '#3f3f46',
          text: '#f4f4f5',
          muted: '#a1a1aa',
          critical: '#ef4444',
          high: '#f97316',
          medium: '#f59e0b',
          low: '#38bdf8',
          safe: '#10b981',
          accent: '#0284c7',
        }
      },
      fontFamily: {
        sans: ['"Plus Jakarta Sans"', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'monospace'],
      }
    },
  },
  plugins: [],
}
