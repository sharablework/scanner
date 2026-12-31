import { chmod, mkdir } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const __dirname = dirname(fileURLToPath(import.meta.url));
const cliRoot = resolve(__dirname, '..');
const outfile = resolve(cliRoot, 'dist/bin.mjs');

await mkdir(dirname(outfile), { recursive: true });

await build({
	entryPoints: [resolve(cliRoot, 'src/bin.ts')],
	outfile,
	bundle: true,
	platform: 'node',
	target: 'node24',
	format: 'esm',
	sourcemap: false,
	logLevel: 'info',
	banner: {
		js: "import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);",
	},
});

await chmod(outfile, 0o755);
