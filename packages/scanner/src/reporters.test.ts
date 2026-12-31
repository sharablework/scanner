import { describe, expect, it } from 'vitest';
import { formatMarkdown, formatPrComment, formatTerminal, PR_COMMENT_MARKER } from './reporters.ts';
import type { ScanReport } from './types.ts';

function sampleReport(overrides: Partial<ScanReport> = {}): ScanReport {
	return {
		id: 'scan_1',
		scannedAt: '2026-12-26T00:00:00.000Z',
		target: 'https://demo.lovable.app',
		appName: 'Demo CRM',
		platform: 'lovable-vite',
		sourceKind: 'url',
		grade: 'F',
		score: 20,
		summary: {
			total: 2,
			critical: 1,
			high: 1,
			medium: 0,
			low: 0,
			info: 0,
			headline: '1 critical and 1 high security issue found.',
		},
		findings: [
			{
				id: 'f1',
				ruleId: 'SUPABASE_MISSING_RLS',
				layer: 'live',
				confidence: 'high',
				title: 'Table "customers" has Row Level Security disabled',
				severity: 'critical',
				category: 'rls-database',
				plainEnglishImpact: 'Anyone with the public anon key can read every customer row.',
				remediation: 'Enable RLS with ALTER TABLE customers ENABLE ROW LEVEL SECURITY.',
				sharableMitigation: 'Sharable enforces row-level policies by default on every table.',
				evidence: { table: 'customers' },
			},
			{
				id: 'f2',
				ruleId: 'CLIENT_ADMIN_CHECK',
				layer: 'static',
				confidence: 'high',
				title: 'Admin route check lives only in client bundle',
				severity: 'high',
				category: 'auth-logic',
				plainEnglishImpact: 'Users can bypass client-side UI checks directly against the API.',
				remediation: 'Enforce role checks server-side in RLS or Edge Functions.',
				sharableMitigation: 'Sharable evaluates roles on the server data plane.',
				evidence: { file: 'src/pages/Admin.tsx', line: 42 },
			},
		],
		metadata: {
			layersRun: ['live', 'static'],
			filesInspected: 12,
			bundlesInspected: 1,
			tablesInspected: 3,
			warnings: [],
		},
		...overrides,
	};
}

describe('formatPrComment', () => {
	it('renders an update-in-place PR Security Scorecard with Shields.io grade badge, findings, fixes, and UTM links', () => {
		const md = formatPrComment(sampleReport());
		expect(md.startsWith(PR_COMMENT_MARKER)).toBe(true);
		expect(md).toContain('img.shields.io/badge/Security_Grade-F_(20%2F100)-e03760');
		expect(md).toContain('`SUPABASE_MISSING_RLS`');
		expect(md).toContain('`src/pages/Admin.tsx:42`');
		expect(md).toContain('How to fix these findings');
		expect(md).toContain('https://scan.sharable.work?utm_source=scanner_action&utm_medium=pr_comment');
		expect(md).toContain('Keep your frontend, offload RLS/auth/secrets to a governed backend — or rebuild on blocks');
	});

	it('speaks as a symbiotic ally in Markdown and terminal summaries', () => {
		const md = formatMarkdown(sampleReport());
		expect(md).toContain('**With Sharable:**');
		expect(md).toContain('Keep your frontend and offload RLS, auth, secrets & PII to a governed backend');
		expect(md).toContain('or rebuild on zero-code blocks');

		const term = formatTerminal(sampleReport());
		expect(term).toContain('Keep your frontend, offload RLS/auth/secrets to a governed backend — or rebuild on blocks');
	});

	it('renders a clean passing scorecard when zero findings exist', () => {
		const md = formatPrComment(
			sampleReport({
				grade: 'A',
				score: 100,
				findings: [],
				summary: {
					total: 0,
					critical: 0,
					high: 0,
					medium: 0,
					low: 0,
					info: 0,
					headline: 'No security issues found.',
				},
			}),
		);
		expect(md.startsWith(PR_COMMENT_MARKER)).toBe(true);
		expect(md).toContain('img.shields.io/badge/Security_Grade-A_(100%2F100)-22d98a');
		expect(md).toContain('No security issues were detected');
		expect(md).not.toContain('How to fix these findings');
	});
});
