import { resolve } from 'node:path';
import { defineConfig } from 'vite';

// Content scripts cannot be ES modules: build the (optional) save-capture script as a classic IIFE.
export default defineConfig({
  build: {
    outDir: resolve(import.meta.dirname, 'dist'),
    emptyOutDir: false,
    target: 'chrome120',
    minify: false,
    lib: {
      entry: resolve(import.meta.dirname, 'src/content/capture.ts'),
      formats: ['iife'],
      name: 'NxtVaultCapture',
      fileName: () => 'capture.js',
    },
  },
});
