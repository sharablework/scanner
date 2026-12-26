#!/usr/bin/env node
/**
 * Polite, strictly passive, zero-PII batch study runner for public showcase apps.
 *
 * Usage:
 *   pnpm study --input urls.txt --out-dir ./study-out [--concurrency 3] [--delay-ms 750] [--limit 1000]
 *
 * Safety & Ethics Guardrails:
 * - Strictly read-only passive checks (reuses SSRF-hardened `ingestUrl` + `scanAppIR`).
 * - Never accesses or stores customer database rows, secrets, or PII.
 * - Default outputs (`study-aggregate.json` and `study-summary.md`) contain ONLY anonymized aggregate stats
 *   with zero URLs, hostnames, app names, or project identifiers.
 */
import { appendFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { ingestUrl, SsrfBlockedError } from '@sharable/app-ir';
import {
	aggregateStudyResults,
	anonymizeReport,
	formatStudyMarkdown,
	parseTargetList,
	type StudyItemResult,
	scanAppIR,
} from '@sharable/scanner';

const USAGE = `
Sharable Passive Security Study Runner (strictly read-only, anonymized aggregate output)

Usage:
  pnpm study --input <urls.txt|urls.csv> --out-dir <dir> [options]

Options:
  --input <path>                  Newline or CSV list of public http(s) showcase URLs
  --out-dir <dir>                 Directory to write anonymized study-aggregate.json & study-summary.md
  --concurrency <n>               Max concurrent workers (default: 3, max: 6)
  --delay-ms <ms>                 Polite delay between requests per worker (default: 750)
  --limit <n>                     Optional cap on number of URLs to scan
  --no-live-probes                Skip passive PostgREST/GoTrue probes (bundle/header checks only)
  --private-disclosure-out <path> Optional local-only JSONL of Critical findings for responsible private
                                  disclosure (NEVER commit or publish this file)
  --help                          Show this help message
`.trim();

function sleep(ms: number): Promise<void> {
	return new Promise((r) => setTimeout(r, ms));
}

function classifyFailure(err: unknown): 'ssrf_blocked' | 'timeout' | 'http_error' | 'network_error' {
	if (err instanceof SsrfBlockedError) return 'ssrf_blocked';
	const msg = err instanceof Error ? err.message.toLowerCase() : '';
	if (msg.includes('abort') || msg.includes('timeout')) return 'timeout';
	if (msg.includes('http 4') || msg.includes('http 5') || msg.includes('status')) return 'http_error';
	return 'network_error';
}

async function main() {
	const args = process.argv.slice(2);
	if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
		console.log(USAGE);
		return;
	}

	let inputPath = '';
	let outDir = '';
	let concurrency = 3;
	let delayMs = 750;
	let limit = 0;
	let enableLiveProbes = true;
	let disclosureOut = '';

	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a === '--input') inputPath = args[++i] ?? '';
		else if (a === '--out-dir') outDir = args[++i] ?? '';
		else if (a === '--concurrency') concurrency = Math.min(6, Math.max(1, Number(args[++i]) || 3));
		else if (a === '--delay-ms') delayMs = Math.max(100, Number(args[++i]) || 750);
		else if (a === '--limit') limit = Math.max(0, Number(args[++i]) || 0);
		else if (a === '--no-live-probes') enableLiveProbes = false;
		else if (a === '--private-disclosure-out') disclosureOut = args[++i] ?? '';
	}

	if (!inputPath || !outDir) {
		console.error('Both --input and --out-dir are required.\n');
		console.error(USAGE);
		process.exitCode = 1;
		return;
	}

	const raw = await readFile(inputPath, 'utf8');
	let urls = parseTargetList(raw);
	if (limit > 0) urls = urls.slice(0, limit);
	if (urls.length === 0) {
		console.error('No valid http(s) URLs found in input file.');
		process.exitCode = 1;
		return;
	}

	await mkdir(outDir, { recursive: true });
	console.error(
		`[study] Starting strictly passive zero-PII scan of ${urls.length} public URLs (concurrency=${concurrency}, delay=${delayMs}ms)...`,
	);

	const results: StudyItemResult[] = new Array(urls.length);
	let nextIdx = 0;
	let done = 0;

	async function worker() {
		while (true) {
			const idx = nextIdx++;
			if (idx >= urls.length) return;
			const url = urls[idx];
			try {
				const ir = await ingestUrl(url);
				const report = await scanAppIR(ir, { enablePassiveBackendProbes: enableLiveProbes });
				results[idx] = anonymizeReport(report);

				if (disclosureOut && report.summary.critical > 0) {
					const note = JSON.stringify({
						url,
						grade: report.grade,
						criticalCount: report.summary.critical,
						criticalRules: [...new Set(report.findings.filter((f) => f.severity === 'critical').map((f) => f.ruleId))],
						scannedAt: report.scannedAt,
					});
					await appendFile(disclosureOut, `${note}\n`, 'utf8');
				}
			} catch (err) {
				results[idx] = { ok: false, reason: classifyFailure(err) };
			}
			done++;
			if (done % 10 === 0 || done === urls.length) {
				console.error(`[study] Progress: ${done}/${urls.length}`);
			}
			if (nextIdx < urls.length) await sleep(delayMs);
		}
	}

	await Promise.all(Array.from({ length: Math.min(concurrency, urls.length) }, () => worker()));

	const agg = aggregateStudyResults(results);
	const md = formatStudyMarkdown(agg);

	const jsonPath = join(outDir, 'study-aggregate.json');
	const mdPath = join(outDir, 'study-summary.md');
	await writeFile(jsonPath, `${JSON.stringify(agg, null, 2)}\n`, 'utf8');
	await writeFile(mdPath, `${md}\n`, 'utf8');

	console.error(
		`[study] Done! Reachable: ${agg.reachableCount}/${agg.totalUrls}, Median score: ${agg.medianScore}/100`,
	);
	console.error(`[study] Wrote anonymized aggregate JSON -> ${jsonPath}`);
	console.error(`[study] Wrote Markdown summary -> ${mdPath}`);
}

main().catch((err) => {
	console.error('[study] Fatal:', err instanceof Error ? err.message : String(err));
	process.exitCode = 1;
});
