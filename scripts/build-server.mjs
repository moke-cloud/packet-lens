// サーバーを単一の ESM ファイルにバンドルする (esbuild)。
// node_modules は external のまま（実行サーバーで `npm ci --omit=dev` 済みを前提）。
import { build } from 'esbuild';
import { rmSync } from 'node:fs';

rmSync('dist/server', { recursive: true, force: true });

await build({
  entryPoints: ['src/server/index.ts'],
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node20',
  outfile: 'dist/server/index.js',
  packages: 'external',
  logLevel: 'info',
});

console.log('server bundled -> dist/server/index.js');
