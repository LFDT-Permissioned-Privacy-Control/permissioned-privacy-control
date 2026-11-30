import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
import path from 'path';

export default defineConfig({
  plugins: [react()],
  define: {
    'import.meta.env.VITE_ALLOW_MOCK_LOGIN': JSON.stringify('true'),
  },
  test: {
    root: __dirname,
    environment: 'jsdom',
    // The browser auth fixtures validate Privado request URLs on an HTTPS origin.
    environmentOptions: { jsdom: { url: 'https://localhost:8443/' } },
    setupFiles: ['./src/test/setup.ts'],
    globals: true,
    css: true,
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
    coverage: {
      provider: 'v8',
      reporter: ['text', 'json', 'html'],
      include: ['src/**/*.{ts,tsx}'],
      exclude: [
        'src/test/**',
        'src/**/*.d.ts',
        'src/main.tsx',
        'src/vite-env.d.ts',
      ],
    },
  },
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
});
