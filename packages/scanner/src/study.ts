import type { FindingCategory, Grade, ScanReport, Severity } from './types.ts';

/**
 * Strictly anonymized per-app result used for aggregate research studies.
 * Contains zero target URLs, hostnames, app names, Supabase project refs, snippets, or PII.
 */
export interface StudyItemSuccess {
	ok: true;
	platform: ScanReport['platform'];
	grade: Grade;
	score: number;
	summary: {
		total: number;
		critical: number;
		high: number;
		medium: number;
		low: number;
		info: number;
	};
	/** Unique rules triggered on this app (with category & severity). */
	rules: { ruleId: string; category: FindingCategory; severity: Severity }[];
}

export interface StudyItemFailure {
	ok: false;
	reason: 'ssrf_blocked' | 'timeout' | 'http_error' | 'network_error';
}

export type StudyItemResult = StudyItemSuccess | StudyItemFailure;

export interface StudyRuleStat {
	ruleId: string;
	category: FindingCategory;
	severity: Severity;
	affectedApps: number;
	affectedPct: number;
}

export interface StudyAggregate {
	generatedAt: string;
	methodology: {
		mode: 'passive_read_only_zero_pii';
		note: string;
	};
	totalUrls: number;
	reachableCount: number;
	failedCount: number;
	failureBreakdown: Record<StudyItemFailure['reason'], number>;
	meanScore: number;
	medianScore: number;
	gradeCounts: Record<Grade, number>;
	gradePercentages: Record<Grade, number>;
	appsWithAnyFindingCount: number;
	appsWithAnyFindingPct: number;
	appsWithCriticalCount: number;
	appsWithCriticalPct: number;
	appsWithHighOrCriticalCount: number;
	appsWithHighOrCriticalPct: number;
	severityTotals: Record<Severity, number>;
	platformBreakdown: { platform: string; count: number; pct: number }[];
	categoryBreakdown: { category: FindingCategory; affectedApps: number; affectedPct: number }[];
	topRules: StudyRuleStat[];
}

/**
 * Parse a newline- or CSV-separated list of public http(s) URLs.
 * Ignores `#` comment lines, strips query/hash fragments, and deduplicates normalized origins+paths.
 */
export function parseTargetList(raw: string): string[] {
	const seen = new Set<string>();
	const urls: string[] = [];

	for (const rawLine of raw.split(/\r?\n/)) {
		const line = rawLine.trim();
		if (!line || line.startsWith('#')) continue;
		const firstCol =
			line
				.split(',')[0]
				?.trim()
				.replace(/^["']|["']$/g, '') ?? '';
		if (!/^https?:\/\//i.test(firstCol)) continue;
		try {
			const u = new URL(firstCol);
			if (u.protocol !== 'http:' && u.protocol !== 'https:') continue;
			u.search = '';
			u.hash = '';
			const normalized = u.toString().replace(/\/$/, '');
			if (!seen.has(normalized)) {
				seen.add(normalized);
				urls.push(normalized);
			}
		} catch {
			// Skip malformed URLs
		}
	}

	return urls;
}

/** Strip every identifying detail from a full ScanReport before adding to aggregate study statistics. */
export function anonymizeReport(report: ScanReport): StudyItemSuccess {
	const seen = new Map<string, { ruleId: string; category: FindingCategory; severity: Severity }>();
	for (const f of report.findings) {
		if (!seen.has(f.ruleId)) {
			seen.set(f.ruleId, { ruleId: f.ruleId, category: f.category, severity: f.severity });
		}
	}
	return {
		ok: true,
		platform: report.platform,
		grade: report.grade,
		score: report.score,
		summary: {
			total: report.summary.total,
			critical: report.summary.critical,
			high: report.summary.high,
			medium: report.summary.medium,
			low: report.summary.low,
			info: report.summary.info,
		},
		rules: [...seen.values()],
	};
}

function roundPct(count: number, total: number): number {
	if (total <= 0) return 0;
	return Math.round((count / total) * 1000) / 10;
}

function computeMedian(sortedAsc: number[]): number {
	if (sortedAsc.length === 0) return 0;
	const mid = Math.floor(sortedAsc.length / 2);
	if (sortedAsc.length % 2 === 1) return sortedAsc[mid];
	return Math.round(((sortedAsc[mid - 1] + sortedAsc[mid]) / 2) * 10) / 10;
}

/** Compute strictly anonymized aggregate statistics across a batch of passive scan results. */
export function aggregateStudyResults(
	items: StudyItemResult[],
	generatedAt = new Date().toISOString(),
): StudyAggregate {
	const successes = items.filter((i): i is StudyItemSuccess => i.ok);
	const failures = items.filter((i): i is StudyItemFailure => !i.ok);

	const failureBreakdown: Record<StudyItemFailure['reason'], number> = {
		ssrf_blocked: 0,
		timeout: 0,
		http_error: 0,
		network_error: 0,
	};
	for (const f of failures) failureBreakdown[f.reason] += 1;

	const n = successes.length;
	const scores = successes.map((s) => s.score).sort((a, b) => a - b);
	const meanScore = n > 0 ? Math.round((scores.reduce((acc, v) => acc + v, 0) / n) * 10) / 10 : 0;
	const medianScore = computeMedian(scores);

	const gradeCounts: Record<Grade, number> = { A: 0, B: 0, C: 0, D: 0, F: 0 };
	const severityTotals: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
	const platformCounts = new Map<string, number>();
	const ruleCounts = new Map<
		string,
		{ ruleId: string; category: FindingCategory; severity: Severity; count: number }
	>();
	const categoryApps = new Map<FindingCategory, number>();

	let appsWithAnyFindingCount = 0;
	let appsWithCriticalCount = 0;
	let appsWithHighOrCriticalCount = 0;

	for (const s of successes) {
		gradeCounts[s.grade] += 1;
		severityTotals.critical += s.summary.critical;
		severityTotals.high += s.summary.high;
		severityTotals.medium += s.summary.medium;
		severityTotals.low += s.summary.low;
		severityTotals.info += s.summary.info;

		if (s.summary.total > 0) appsWithAnyFindingCount += 1;
		if (s.summary.critical > 0) appsWithCriticalCount += 1;
		if (s.summary.critical > 0 || s.summary.high > 0) appsWithHighOrCriticalCount += 1;

		platformCounts.set(s.platform, (platformCounts.get(s.platform) ?? 0) + 1);

		const seenCats = new Set<FindingCategory>();
		for (const r of s.rules) {
			const existing = ruleCounts.get(r.ruleId);
			if (existing) existing.count += 1;
			else ruleCounts.set(r.ruleId, { ...r, count: 1 });
			seenCats.add(r.category);
		}
		for (const cat of seenCats) {
			categoryApps.set(cat, (categoryApps.get(cat) ?? 0) + 1);
		}
	}

	const gradePercentages: Record<Grade, number> = {
		A: roundPct(gradeCounts.A, n),
		B: roundPct(gradeCounts.B, n),
		C: roundPct(gradeCounts.C, n),
		D: roundPct(gradeCounts.D, n),
		F: roundPct(gradeCounts.F, n),
	};

	const platformBreakdown = [...platformCounts.entries()]
		.sort((a, b) => b[1] - a[1])
		.map(([platform, count]) => ({ platform, count, pct: roundPct(count, n) }));

	const categoryBreakdown = [...categoryApps.entries()]
		.sort((a, b) => b[1] - a[1])
		.map(([category, affectedApps]) => ({ category, affectedApps, affectedPct: roundPct(affectedApps, n) }));

	const topRules: StudyRuleStat[] = [...ruleCounts.values()]
		.sort((a, b) => b.count - a.count)
		.map((r) => ({
			ruleId: r.ruleId,
			category: r.category,
			severity: r.severity,
			affectedApps: r.count,
			affectedPct: roundPct(r.count, n),
		}));

	return {
		generatedAt,
		methodology: {
			mode: 'passive_read_only_zero_pii',
			note: 'Strictly passive, read-only public metadata and client-bundle checks. Zero customer rows accessed, zero credentials stored, and all target URLs/identifiers stripped before aggregation.',
		},
		totalUrls: items.length,
		reachableCount: n,
		failedCount: failures.length,
		failureBreakdown,
		meanScore,
		medianScore,
		gradeCounts,
		gradePercentages,
		appsWithAnyFindingCount,
		appsWithAnyFindingPct: roundPct(appsWithAnyFindingCount, n),
		appsWithCriticalCount,
		appsWithCriticalPct: roundPct(appsWithCriticalCount, n),
		appsWithHighOrCriticalCount,
		appsWithHighOrCriticalPct: roundPct(appsWithHighOrCriticalCount, n),
		severityTotals,
		platformBreakdown,
		categoryBreakdown,
		topRules,
	};
}

/** Render a publication-ready Markdown digest from anonymized aggregate study statistics. */
export function formatStudyMarkdown(agg: StudyAggregate): string {
	const lines: string[] = [
		'# State of Vibe-Coded App Security - Aggregate Study Summary',
		'',
		`- **Generated:** ${agg.generatedAt}`,
		`- **Methodology:** Passive, read-only, zero-PII checks (zero URLs or identifiers retained)`,
		`- **Sample size:** ${agg.reachableCount} reachable public apps analyzed (${agg.totalUrls} URLs queued, ${agg.failedCount} unreachable/skipped)`,
		`- **Median security score:** ${agg.medianScore}/100 (mean ${agg.meanScore}/100)`,
		`- **Apps with >= 1 Critical finding:** ${agg.appsWithCriticalCount} (${agg.appsWithCriticalPct}%)`,
		`- **Apps with >= 1 High or Critical finding:** ${agg.appsWithHighOrCriticalCount} (${agg.appsWithHighOrCriticalPct}%)`,
		`- **Apps with any finding:** ${agg.appsWithAnyFindingCount} (${agg.appsWithAnyFindingPct}%)`,
		'',
		'## Security Grade Distribution',
		'',
		'| Grade | Apps | Share |',
		'| :---: | ---: | ---: |',
		...(['A', 'B', 'C', 'D', 'F'] as const).map(
			(g) => `| **${g}** | ${agg.gradeCounts[g]} | ${agg.gradePercentages[g]}% |`,
		),
		'',
		'## Top Security Rules Triggered',
		'',
		'| Rule ID | Severity | Category | Affected Apps | Share |',
		'| :--- | :--- | :--- | ---: | ---: |',
		...agg.topRules
			.slice(0, 15)
			.map(
				(r) =>
					`| \`${r.ruleId}\` | ${r.severity.toUpperCase()} | \`${r.category}\` | ${r.affectedApps} | ${r.affectedPct}% |`,
			),
		'',
		'## Detected Platform Mix',
		'',
		'| Platform | Apps | Share |',
		'| :--- | ---: | ---: |',
		...agg.platformBreakdown.map((p) => `| \`${p.platform}\` | ${p.count} | ${p.pct}% |`),
		'',
	];
	return lines.join('\n');
}
