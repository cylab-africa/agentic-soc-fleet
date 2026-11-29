import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The backend serves dist/ and the /api routes on one origin. For development,
// `npm run dev` proxies /api to a running backend (self-signed TLS accepted).
export default defineConfig({
  plugins: [react()],
  build: { outDir: 'dist', sourcemap: false, assetsInlineLimit: 0 },
  server: {
    proxy: { '/api': { target: process.env.ASSISTANT_DEV_BACKEND || 'https://127.0.0.1:8443', secure: false } },
  },
});
