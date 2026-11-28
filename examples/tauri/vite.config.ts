import { defineConfig } from 'vite';

// `vite build` output goes to dist/, which tauri.conf.json serves. The .wasm is imported with `?url` in src/main.ts.
export default defineConfig({ clearScreen: false, server: { port: 1420, strictPort: true }, build: { target: 'es2022' } });
