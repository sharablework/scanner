import { execFile } from 'node:child_process';
import { access, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const cliRoot = resolve(__dirname, '..');
const binPath = resolve(cliRoot, 'dist/bin.mjs');
const buildScript = resolve(cliRoot, 'scripts/build.mjs');

async function ensureCliBuilt(): Promise<void> {
	try {
		await access(binPath);
	} catch {
		await execFileAsync(process.execPath, [buildScript], { cwd: cliRoot });
	}
}

describe('CLI npm packaging & bundled standalone smoke test (@sharablework/scanner)', () => {
	it('is publish-ready as @sharablework/scanner with zero runtime workspace dependencies', async () => {
		const pkg = JSON.parse(await readFile(resolve(cliRoot, 'package.json'), 'utf8')) as {
			name: string;
			private: boolean;
			license: string;
			bin: Record<string, string>;
			files: string[];
			publishConfig?: { access?: string };
			dependencies?: Record<string, string>;
		};

		expect(pkg.name).toBe('@sharablework/scanner');
		expect(pkg.private).toBe(false);
		expect(pkg.license).toBe('Apache-2.0');
		expect(pkg.publishConfig?.access).toBe('public');
		expect(pkg.bin.scanner).toBe('./dist/bin.mjs');
		expect(pkg.bin['sharable-scan']).toBe('./dist/bin.mjs');
		expect(pkg.files).toContain('dist');
		// All workspace packages are bundled into dist/bin.mjs so npx has zero broken workspace refs
		expect(pkg.dependencies).toBeUndefined();
	});

	it('executes the bundled dist/bin.mjs standalone for --help and directory scanning', async () => {
		await ensureCliBuilt();

		const help = await execFileAsync(process.execPath, [binPath, '--help']);
		expect(help.stdout).toContain('npx @sharablework/scanner');
		expect(help.stdout).not.toContain('Base44');

		const fixtureDir = await mkdtemp(join(tmpdir(), 'sharable-cli-smoke-'));
		try {
			await mkdir(join(fixtureDir, 'supabase/migrations'), { recursive: true });
			await mkdir(join(fixtureDir, 'src'), { recursive: true });
			await writeFile(
				join(fixtureDir, 'supabase/migrations/001_init.sql'),
				'CREATE TABLE public.customers (id uuid primary key, email text);\n',
				'utf8',
			);
			await writeFile(
				join(fixtureDir, 'src/Admin.tsx'),
				'export const isAdmin = () => localStorage.getItem("isAdmin") === "true";\n',
				'utf8',
			);

			const scan = await execFileAsync(process.execPath, [binPath, fixtureDir, '--format', 'json', '--no-live-probes']);
			const report = JSON.parse(scan.stdout) as {
				grade: string;
				findings: { ruleId: string }[];
			};
			const ruleIds = report.findings.map((f) => f.ruleId);
			expect(ruleIds).toContain('SQL_RLS_DISABLED');
			expect(ruleIds).toContain('CLIENT_SIDE_ADMIN_CHECK');
			expect(['D', 'F']).toContain(report.grade);

			let exitCode = 0;
			try {
				await execFileAsync(process.execPath, [
					binPath,
					fixtureDir,
					'--format',
					'table',
					'--no-live-probes',
					'--fail-on',
					'critical',
				]);
			} catch (err) {
				exitCode = (err as { code?: number }).code ?? 0;
			}
			expect(exitCode).toBe(1);
		} finally {
			await rm(fixtureDir, { recursive: true, force: true });
		}
	});
});
