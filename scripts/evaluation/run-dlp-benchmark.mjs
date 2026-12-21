import { build } from 'esbuild';
import { mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

mkdirSync('.cache/evaluation', { recursive: true });
const outfile = resolve('.cache/evaluation/dlp-benchmark-runner.mjs');

await build({
  entryPoints: ['scripts/evaluation/dlp-benchmark-runner.ts'],
  outfile,
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  external: ['happy-dom'],
});

await import(pathToFileURL(outfile).href);
