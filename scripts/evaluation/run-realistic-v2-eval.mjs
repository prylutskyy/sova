import { build } from 'esbuild';
import { mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { spawn } from 'node:child_process';

mkdirSync('.cache/evaluation', { recursive: true });
const outfile = resolve('.cache/evaluation/realistic-v2-eval-worker.mjs');

await build({
  entryPoints: ['scripts/evaluation/realistic-v2-eval-worker.ts'],
  outfile,
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
});

const child = spawn(process.execPath, [outfile, ...process.argv.slice(2)], {
  stdio: 'inherit',
  env: process.env,
});

child.on('exit', (code) => {
  process.exitCode = code ?? 1;
});
child.on('error', (err) => {
  console.error(err);
  process.exitCode = 1;
});
