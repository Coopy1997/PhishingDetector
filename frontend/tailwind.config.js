/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'ui-sans-serif', 'system-ui', 'sans-serif'],
      },
      colors: {
        midnight: '#06111f',
        panel: '#0d1b2f',
        cyanfire: '#2ee9ff',
        matrix: '#44f29b',
      },
      boxShadow: {
        glow: '0 0 40px rgba(46, 233, 255, 0.16)',
      },
    },
  },
  plugins: [],
}
