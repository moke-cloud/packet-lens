import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { fileURLToPath } from 'node:url';

const r = (p: string): string => fileURLToPath(new URL(p, import.meta.url));

export default defineConfig({
  root: r('src/client'),
  // 静的フォルダ配信（サブパスでも動くよう相対パス）
  base: './',
  plugins: [react()],
  resolve: {
    alias: {
      '@shared': r('src/shared'),
    },
  },
  build: {
    outDir: r('dist/client'),
    emptyOutDir: true,
    sourcemap: false,
  },
  server: {
    port: 5173,
    // 開発時は API / SSE を Fastify (8080) にプロキシ
    proxy: {
      '/api': {
        target: 'http://localhost:8080',
        changeOrigin: true,
      },
    },
  },
});
