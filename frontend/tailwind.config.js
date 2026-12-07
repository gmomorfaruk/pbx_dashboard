/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        ink: '#152238',
        muted: '#718096',
        canvas: '#f5f7fb',
        primary: '#2457e6',
      },
    },
  },
  plugins: [],
};
