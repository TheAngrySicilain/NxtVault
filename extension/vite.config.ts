import { resolve } from 'node:path';
import { copyFileSync, mkdirSync } from 'node:fs';
import { defineConfig } from 'vite';

// Shared data files come from the .NET projects so app and extension use identical lists.
const root = resolve(import.meta.dirname, '..');
function copySharedData() {
  return {
    name: 'copy-shared-data',
    closeBundle() {
      mkdirSync(resolve(import.meta.dirname, 'dist/data'), { recursive: true });
      copyFileSync(resolve(root, 'src/Vault.Ipc/Resources/public_suffix_list.dat'), resolve(import.meta.dirname, 'dist/data/public_suffix_list.dat'));
      copyFileSync(resolve(root, 'src/Vault.Core/Resources/eff_large_wordlist.txt'), resolve(import.meta.dirname, 'dist/data/eff_large_wordlist.txt'));
    },
  };
}

export default defineConfig({
  root: 'src',
  publicDir: resolve(import.meta.dirname, 'public'),
  base: './',
  build: {
    outDir: resolve(import.meta.dirname, 'dist'),
    emptyOutDir: true,
    target: 'chrome120',
    sourcemap: false,
    minify: false, // keep the shipped code reviewable
    modulePreload: false,
    rollupOptions: {
      input: {
        background: resolve(import.meta.dirname, 'src/background/main.ts'),
        popup: resolve(import.meta.dirname, 'src/popup/index.html'),
      },
      output: {
        entryFileNames: '[name].js',
        chunkFileNames: 'chunks/[name].js',
        assetFileNames: 'assets/[name][extname]',
      },
    },
  },
  plugins: [copySharedData()],
});
