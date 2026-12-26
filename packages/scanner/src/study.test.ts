import { describe, expect, it } from 'vitest';
import { aggregateStudyResults, anonymizeReport, formatStudyMarkdown, parseTargetList } from './study.ts';
import type { ScanReport } from './types.ts';

function makeReport(overrides: Partial<ScanReport> = {}): ScanReport {
	return {
		id: 'scan_test',
		scannedAt: '2026-12-26T00:00:00.000Z',
		target: 'https://secret-startup-demo.lovable.app',
		appName: 'Secret Startup CRM',
		platform: 'lovable-vite',
		sourceKind: 'url',
		grade: 'F',
		score: 25,
		summary: {
			total: 2,
			critical: 1,
			high: 1,
			medium: 0,
			low: 0,
			info: 0,
			headline: 'Critical exposure detected.',
		},
		findings: [
			{
				id: 'f1',
				ruleId: 'SUPABASE_MISSING_RLS',
				layer: 'live',
				confidence: 'high',
				title: 'Table exposed',
				severity: 'critical',
				category: 'rls-database',
				plainEnglishImpact: 'Public rows.',
				remediation: 'Enable RLS.',
				sharableMitigation: 'Enforced by platform.',
				evidence: { url: 'https://xyzproj.supabase.co/rest/v1/customers' },
			},
			{
				id: 'f2',
				ruleId: 'CLIENT_ADMIN_CHECK',
				layer: 'static',
				confidence: 'high',
				title: 'Client check',
				severity: 'high',
				category: 'auth-logic',
				plainEnglishImpact: 'Bypassable.',
				remediation: 'Move server-side.',
				sharableMitigation: 'Server roles.',
				evidence: { file: 'src/Admin.tsx', line: 12 },
			},
		],
		metadata: {
			layersRun: ['live', 'static'],
			filesInspected: 4,
			bundlesInspected: 1,
			tablesInspected: 2,
			supabaseUrl: 'https://xyzproj.supabase.co',
			warnings: [],
		},
		...overrides,
	};
}

describe('Wave 2 passive security study harness', () => {
	it('parses, normalizes, strips queries/fragments, and deduplicates target URL lists', () => {
		const urls = parseTargetList(`
			# Comment line
			https://alpha.lovable.app/?ref=showcase#top
			https://alpha.lovable.app/
			"https://beta.bolt.new",showcase
			not-a-url
			ftp://ignored.example.com
			https://gamma.vercel.app/app
		`);
		expect(urls).toEqual(['https://alpha.lovable.app', 'https://beta.bolt.new', 'https://gamma.vercel.app/app']);
	});

	it('aggregates anonymized statistics with zero target URLs, app names, or Supabase refs retained', () => {
		const r1 = anonymizeReport(makeReport());
		const r2 = anonymizeReport(
			makeReport({
				target: 'https://clean-app.vercel.app',
				appName: 'Clean App',
				platform: 'v0-next',
				grade: 'A',
				score: 95,
				summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, headline: 'Clean.' },
				findings: [],
			}),
		);

		const agg = aggregateStudyResults([r1, r2, { ok: false, reason: 'timeout' }], '2026-12-26T00:00:00.000Z');
		expect(agg.totalUrls).toBe(3);
		expect(agg.reachableCount).toBe(2);
		expect(agg.failedCount).toBe(1);
		expect(agg.failureBreakdown.timeout).toBe(1);
		expect(agg.medianScore).toBe(60);
		expect(agg.appsWithCriticalCount).toBe(1);
		expect(agg.appsWithCriticalPct).toBe(50);
		expect(agg.gradeCounts.A).toBe(1);
		expect(agg.gradeCounts.F).toBe(1);
		expect(agg.topRules[0]).toMatchObject({ ruleId: 'SUPABASE_MISSING_RLS', affectedApps: 1, affectedPct: 50 });

		const md = formatStudyMarkdown(agg);
		const combined = `${JSON.stringify(agg)}\n${md}`;
		expect(combined).not.toContain('secret-startup-demo');
		expect(combined).not.toContain('Secret Startup CRM');
		expect(combined).not.toContain('xyzproj.supabase.co');
		expect(combined).not.toContain('clean-app.vercel.app');
		expect(md).toContain('50%');
		expect(md).toContain('`SUPABASE_MISSING_RLS`');
	});
});
