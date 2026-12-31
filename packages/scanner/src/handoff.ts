import { createHmac, timingSafeEqual } from 'node:crypto';
import type { AppIR } from '@sharable/app-ir';
import type { ScanReport } from './types.ts';

export type HandoffMode = 'backend' | 'blocks';

export interface CreateHandoffTokenOptions {
	ttlSeconds?: number;
	recommendedMode?: HandoffMode;
}

export interface MigrationHandoffPayload {
	version: 1;
	issuedAt: number;
	expiresAt: number;
	scanId: string;
	target: string;
	appName?: string;
	platform: AppIR['provenance']['platform'];
	sourceKind: AppIR['provenance']['sourceKind'];
	supabaseUrl?: string;
	/** Optional recommended Sharable onboarding path ('backend' = keep frontend + governed backend; 'blocks' = rebuild on zero-code blocks). */
	recommendedMode?: HandoffMode;
	/** Sanitized table names and columns (never row values or secrets). */
	tables: { name: string; columns: string[]; rlsEnabled: boolean | null }[];
	routes: string[];
	edgeFunctions: string[];
	grade: ScanReport['grade'];
	score: number;
	findingSummary: {
		critical: number;
		high: number;
		medium: number;
		topRuleIds: string[];
	};
}

/**
 * Create a sanitized, HMAC-SHA256 signed handoff token for `app.sharable.work/migrate?handoff=…`.
 * Strips all raw keys, secrets, and record data so only structural metadata crosses origins.
 * Keeps `version: 1` backward-compatible with `sharablework-platform`.
 */
export function createMigrationHandoffToken(
	ir: AppIR,
	report: ScanReport,
	signingSecret: string,
	ttlOrOptions: number | CreateHandoffTokenOptions = 3600,
): string {
	const ttlSeconds = typeof ttlOrOptions === 'number' ? ttlOrOptions : (ttlOrOptions.ttlSeconds ?? 3600);
	const recommendedMode = typeof ttlOrOptions === 'number' ? undefined : ttlOrOptions.recommendedMode;
	const now = Math.floor(Date.now() / 1000);
	const db = ir.liveDatabase ?? ir.database;
	const payload: MigrationHandoffPayload = {
		version: 1,
		issuedAt: now,
		expiresAt: now + ttlSeconds,
		scanId: report.id,
		target: report.target,
		appName: report.appName,
		platform: report.platform,
		sourceKind: report.sourceKind,
		supabaseUrl: ir.backend.supabaseUrls[0],
		...(recommendedMode ? { recommendedMode } : {}),
		tables: db.tables.slice(0, 60).map((t) => ({
			name: t.name,
			columns: t.columns.slice(0, 40).map((c) => c.name),
			rlsEnabled: t.rlsEnabled,
		})),
		routes: ir.frontend.routes.slice(0, 50).map((r) => r.path),
		edgeFunctions: ir.backend.edgeFunctions.slice(0, 30).map((f) => f.name),
		grade: report.grade,
		score: report.score,
		findingSummary: {
			critical: report.summary.critical,
			high: report.summary.high,
			medium: report.summary.medium,
			topRuleIds: [...new Set(report.findings.slice(0, 12).map((f) => f.ruleId))],
		},
	};
	const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
	const sig = createHmac('sha256', signingSecret).update(body).digest('base64url');
	return `${body}.${sig}`;
}

/**
 * Build a `sharable.work` migration handoff URL with an optional mode tag (`&mode=backend` or `&mode=blocks`).
 */
export function buildMigrationHandoffUrl(sharableAppUrl: string, token: string, mode?: HandoffMode): string {
	const base = sharableAppUrl.replace(/\/+$/, '');
	const query = `handoff=${encodeURIComponent(token)}${mode ? `&mode=${mode}` : ''}`;
	return `${base}/migrate?${query}`;
}

/**
 * Return a mode-tagged copy of an existing handoff URL (`&mode=backend` or `&mode=blocks`).
 */
export function withHandoffMode(handoffUrl: string, mode: HandoffMode): string {
	try {
		const url = new URL(handoffUrl);
		url.searchParams.set('mode', mode);
		return url.toString();
	} catch {
		const sep = handoffUrl.includes('?') ? '&' : '?';
		return `${handoffUrl}${sep}mode=${mode}`;
	}
}

export function verifyMigrationHandoffToken(token: string, signingSecret: string): MigrationHandoffPayload | null {
	const dot = token.indexOf('.');
	if (dot === -1) return null;
	const body = token.slice(0, dot);
	const sig = token.slice(dot + 1);
	const expected = createHmac('sha256', signingSecret).update(body).digest('base64url');
	const sigBuf = Buffer.from(sig);
	const expBuf = Buffer.from(expected);
	if (sigBuf.length !== expBuf.length || !timingSafeEqual(sigBuf, expBuf)) return null;
	try {
		const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as MigrationHandoffPayload;
		if (parsed.version !== 1) return null;
		if (parsed.expiresAt < Math.floor(Date.now() / 1000)) return null;
		if (
			parsed.recommendedMode !== undefined &&
			parsed.recommendedMode !== 'backend' &&
			parsed.recommendedMode !== 'blocks'
		) {
			return null;
		}
		return parsed;
	} catch {
		return null;
	}
}
