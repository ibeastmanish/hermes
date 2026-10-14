import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@tauri-apps/api/core': path.resolve(__dirname, './src/mockTauri.js'),
      '@tauri-apps/api/event': path.resolve(__dirname, './src/mockTauri.js'),
      '@tauri-apps/api': path.resolve(__dirname, './src/mockTauri.js'),
    },
  },
  server: {
    port: 5174,
    strictPort: false,
  },
});
