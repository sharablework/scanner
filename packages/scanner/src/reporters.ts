import type { Finding, Grade, ScanReport, Severity } from './types.ts';

export const PR_COMMENT_MARKER = '<!-- sharable-security-scanner -->';

const GRADE_BADGE_COLOR: Record<Grade, string> = {
	A: '22d98a',
	B: '2ccdf5',
	C: 'ffc45e',
	D: 'e67e22',
	F: 'e03760',
};

function sarifLevel(sev: Severity): 'error' | 'warning' | 'note' {
	if (sev === 'critical' || sev === 'high') return 'error';
	if (sev === 'medium') return 'warning';
	return 'note';
}

/** Export a ScanReport as SARIF 2.1.0 JSON for GitHub Code Scanning and CI pipelines. */
export function formatSarif(report: ScanReport): Record<string, unknown> {
	const rulesMap = new Map<string, Finding>();
	for (const f of report.findings) {
		if (!rulesMap.has(f.ruleId)) rulesMap.set(f.ruleId, f);
	}

	return {
		$schema: 'https://json.schemastore.org/sarif-2.1.0.json',
		version: '2.1.0',
		runs: [
			{
				tool: {
					driver: {
						name: 'Sharable Security Scanner',
						informationUri: 'https://sharable.work/security?utm_source=scanner_action&utm_medium=sarif',
						version: '0.1.0',
						rules: [...rulesMap.values()].map((f) => ({
							id: f.ruleId,
							shortDescription: { text: f.title },
							fullDescription: { text: f.plainEnglishImpact },
							help: {
								text: `${f.remediation}\n\nSharable mitigation: ${f.sharableMitigation}`,
							},
							properties: {
								tags: [f.category, ...(f.cwe ? [f.cwe] : []), ...(f.owasp ? [f.owasp] : [])],
								severity: f.severity,
							},
						})),
					},
				},
				results: report.findings.map((f) => ({
					ruleId: f.ruleId,
					level: sarifLevel(f.severity),
					message: { text: `${f.title} — ${f.plainEnglishImpact}` },
					locations: [
						{
							physicalLocation: {
								artifactLocation: { uri: f.evidence.file ?? f.evidence.url ?? report.target },
								...(f.evidence.line ? { region: { startLine: f.evidence.line } } : {}),
							},
						},
					],
				})),
			},
		],
	};
}

/** Export a ScanReport as clean Markdown for PR comments, docs, or sharing. */
export function formatMarkdown(report: ScanReport): string {
	const lines: string[] = [
		`# Security Scan Report — ${report.appName ?? report.target}`,
		'',
		`- **Grade:** ${report.grade} (${report.score}/100)`,
		`- **Target:** \`${report.target}\` (${report.platform}, via ${report.sourceKind})`,
		`- **Summary:** ${report.summary.headline}`,
		`- **Counts:** ${report.summary.critical} critical · ${report.summary.high} high · ${report.summary.medium} medium · ${report.summary.low} low · ${report.summary.info} info`,
		'',
	];

	if (report.findings.length === 0) {
		lines.push(
			'No security issues were detected across the inspected surfaces.',
			'',
			'---',
			'*Scanned with [Sharable Security Scanner](https://sharable.work/security?utm_source=scanner_cli&utm_medium=markdown) (Apache-2.0) — keep your frontend, offload RLS/auth/secrets to a governed backend, or rebuild on blocks.*',
		);
		return lines.join('\n');
	}

	lines.push('## Findings', '');
	for (const f of report.findings) {
		const loc = f.evidence.file
			? `${f.evidence.file}${f.evidence.line ? `:${f.evidence.line}` : ''}`
			: (f.evidence.url ?? f.evidence.table ?? '');
		lines.push(`### [${f.severity.toUpperCase()}] ${f.title}`);
		if (loc) lines.push(`- **Where:** \`${loc}\``);
		lines.push(`- **Impact:** ${f.plainEnglishImpact}`);
		lines.push(`- **Fix in place:** ${f.remediation}`);
		lines.push(`- **With Sharable:** ${f.sharableMitigation}`);
		lines.push('');
	}

	lines.push(
		'---',
		'*Keep your frontend and offload RLS, auth, secrets & PII to a governed backend — or rebuild on zero-code blocks — with [Sharable](https://sharable.work/security?utm_source=scanner_cli&utm_medium=markdown) (Apache-2.0 scanner).*',
	);

	return lines.join('\n');
}

/** Compact terminal report for `sharable-scan` CLI. */
export function formatTerminal(report: ScanReport): string {
	const badge: Record<Severity, string> = {
		critical: 'CRIT',
		high: 'HIGH',
		medium: 'MED ',
		low: 'LOW ',
		info: 'INFO',
	};
	const out: string[] = [
		`Sharable Security Scanner — ${report.appName ?? report.target}`,
		`Grade: ${report.grade} (${report.score}/100)  |  Platform: ${report.platform}  |  Source: ${report.sourceKind}`,
		report.summary.headline,
		`Critical: ${report.summary.critical}  High: ${report.summary.high}  Medium: ${report.summary.medium}  Low: ${report.summary.low}  Info: ${report.summary.info}`,
		'',
	];

	for (const f of report.findings) {
		const loc = f.evidence.file
			? `${f.evidence.file}${f.evidence.line ? `:${f.evidence.line}` : ''}`
			: (f.evidence.url ?? f.evidence.table ?? '');
		out.push(`[${badge[f.severity]}] ${f.ruleId} — ${f.title}`);
		if (loc) out.push(`       Location: ${loc}`);
		out.push(`       Impact:   ${f.plainEnglishImpact}`);
		out.push(`       Fix:      ${f.remediation}`);
		out.push('');
	}
	out.push(
		'Keep your frontend, offload RLS/auth/secrets to a governed backend — or rebuild on blocks: https://sharable.work/security?utm_source=scanner_cli&utm_medium=terminal',
	);
	return out.join('\n');
}

/**
 * Compact, high-signal Pull Request Security Scorecard comment.
 * Includes a stable hidden marker so CI updates one comment in place instead of spamming PRs.
 */
export function formatPrComment(report: ScanReport, opts: { maxInlineFindings?: number } = {}): string {
	const maxInline = opts.maxInlineFindings ?? 10;
	const badgeColor = GRADE_BADGE_COLOR[report.grade];
	const gradeBadge = `![Security Grade: ${report.grade}](https://img.shields.io/badge/Security_Grade-${report.grade}_(${report.score}%2F100)-${badgeColor}?style=for-the-badge)`;
	const lines: string[] = [
		PR_COMMENT_MARKER,
		`### Sharable Security Scorecard`,
		'',
		`${gradeBadge}`,
		'',
		`> **${report.summary.headline}**`,
		'',
		'| Critical | High | Medium | Low | Info | Platform |',
		'| :---: | :---: | :---: | :---: | :---: | :--- |',
		`| **${report.summary.critical}** | **${report.summary.high}** | ${report.summary.medium} | ${report.summary.low} | ${report.summary.info} | \`${report.platform}\` |`,
		'',
	];

	if (report.findings.length === 0) {
		lines.push(
			'No security issues were detected across the inspected surfaces.',
			'',
			'---',
			'<sub>Scanned with <a href="https://scan.sharable.work?utm_source=scanner_action&utm_medium=pr_comment">Sharable Security Scanner</a> (Apache-2.0) · <a href="https://sharable.work/security?utm_source=scanner_action&utm_medium=pr_comment">Keep your frontend, offload RLS/auth/secrets to a governed backend — or rebuild on blocks</a></sub>',
		);
		return lines.join('\n');
	}

	const shown = report.findings.slice(0, maxInline);
	lines.push('<details open>', `<summary><strong>Findings (${report.findings.length})</strong></summary>`, '');
	lines.push('| Severity | Rule | Finding | Location |');
	lines.push('| :--- | :--- | :--- | :--- |');
	for (const f of shown) {
		const loc = f.evidence.file
			? `\`${f.evidence.file}${f.evidence.line ? `:${f.evidence.line}` : ''}\``
			: f.evidence.table
				? `\`table:${f.evidence.table}\``
				: f.evidence.url
					? `\`${f.evidence.url}\``
					: '-';
		const safeTitle = f.title.replace(/\|/g, '\\|');
		lines.push(`| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | ${safeTitle} | ${loc} |`);
	}
	if (report.findings.length > shown.length) {
		lines.push('', `*...and ${report.findings.length - shown.length} additional finding(s) in the full SARIF report.*`);
	}
	lines.push('', '</details>', '');

	lines.push('<details>', '<summary>How to fix these findings</summary>', '');
	for (const f of shown) {
		lines.push(`- **\`${f.ruleId}\` (${f.severity.toUpperCase()}):** ${f.remediation}`);
		lines.push(`  - *With Sharable:* ${f.sharableMitigation}`);
	}
	lines.push('', '</details>', '');

	lines.push(
		'---',
		'<sub>Scanned with <a href="https://scan.sharable.work?utm_source=scanner_action&utm_medium=pr_comment">Sharable Security Scanner</a> (Apache-2.0) · <a href="https://sharable.work/security?utm_source=scanner_action&utm_medium=pr_comment">Keep your frontend, offload RLS/auth/secrets to a governed backend — or rebuild on blocks</a></sub>',
	);

	return lines.join('\n');
}
