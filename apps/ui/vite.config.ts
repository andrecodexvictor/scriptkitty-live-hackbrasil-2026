import { defineConfig } from 'vite';

export default defineConfig({
  base: process.env.UI_BASE === '/console/' ? '/console/' : '/',
  // Resolve OpenUI's hoisted peer against this workspace's Zod 4.
  resolve: { dedupe: ['zod'] },
  build: {
    outDir: 'dist',
    target: 'es2022',
    minify: 'esbuild',
    cssMinify: true,
    sourcemap: false,
    rollupOptions: {
      input: {
        console: 'index.html',
        admin: 'admin/index.html',
      },
      output: {
        manualChunks(id) {
          if (id.includes('node_modules')) {
            if (id.includes('@openuidev') || id.includes('zod')) {
              return 'vendor-openui';
            }
            if (id.includes('motion')) {
              return 'vendor-motion';
            }
            return 'vendor';
          }
          return undefined;
        },
      },
    },
  },
});
