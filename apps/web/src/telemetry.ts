import type { HandoffMode, ScanReport } from '@sharable/scanner';

/**
 * Lightweight, zero-dependency PostHog + `.sharable.work` attribution helper for the Scanner Web UI.
 *
 * - Shares the `.sharable.work` `sharable_attr` cookie written by `sharable.work` so traffic from
 *   marketing -> `scan.sharable.work` -> `app.sharable.work/migrate` stays stitched end-to-end.
 * - Strictly zero PII: never records target URLs, repo names, filenames, or credentials.
 * - Inactive on localhost/self-hosted deployments unless `VITE_POSTHOG_KEY` is explicitly provided.
 */
const DEFAULT_SHARABLE_POSTHOG_KEY = 'phc_xKSgdMT2zY5W8qBHCTpjee7HfKhHBjNFRPew765zqiYZ';
const OPTOUT_KEY = 'sharable_telemetry_optout';
const ATTR_COOKIE = 'sharable_attr';
const AID_KEY = 'sharable_aid';

interface SharedAttribution {
	aid?: string;
	first_channel?: string;
	first_detail?: string;
	first_landing?: string;
	last_channel?: string;
	last_detail?: string;
	last_utm?: Record<string, string>;
	first_utm?: Record<string, string>;
}

function isOptedOut(): boolean {
	try {
		return localStorage.getItem(OPTOUT_KEY) === '1';
	} catch {
		return false;
	}
}

function readCookie(name: string): string {
	try {
		const m = document.cookie.match(new RegExp(`(?:^|;\\s*)${name}=([^;]*)`));
		return m?.[1] ? decodeURIComponent(m[1]) : '';
	} catch {
		return '';
	}
}

function readAttribution(): SharedAttribution {
	try {
		const raw = readCookie(ATTR_COOKIE);
		if (raw) {
			const parsed = JSON.parse(raw) as SharedAttribution;
			if (parsed && typeof parsed === 'object') return parsed;
		}
	} catch {
		// ignore malformed cookie
	}
	return {};
}

function getDistinctId(attr: SharedAttribution): string {
	if (attr.aid) return attr.aid;
	try {
		const existing = localStorage.getItem(AID_KEY);
		if (existing) return existing;
		const bytes = new Uint8Array(8);
		crypto.getRandomValues(bytes);
		const hex = [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
		const next = `shv_${hex}`;
		localStorage.setItem(AID_KEY, next);
		return next;
	} catch {
		return 'scanner-web-anon';
	}
}

function resolvePostHogConfig(): { apiKey: string; host: string } {
	const envKey = (import.meta.env.VITE_POSTHOG_KEY as string | undefined) ?? '';
	const envHost = (import.meta.env.VITE_POSTHOG_HOST as string | undefined) ?? 'https://us.i.posthog.com';
	const host = envHost.replace(/\/+$/, '');
	if (envKey) return { apiKey: envKey, host };
	const hostname = typeof window !== 'undefined' ? window.location.hostname.toLowerCase() : '';
	if (hostname === 'scan.sharable.work' || hostname.endsWith('.sharable.work')) {
		return { apiKey: DEFAULT_SHARABLE_POSTHOG_KEY, host };
	}
	return { apiKey: '', host };
}

export function trackScannerEvent(event: string, extra: Record<string, unknown> = {}): void {
	if (typeof window === 'undefined' || isOptedOut()) return;
	const { apiKey, host } = resolvePostHogConfig();
	if (!apiKey) return;

	const attr = readAttribution();
	const params = new URLSearchParams(window.location.search);
	const payload = JSON.stringify({
		api_key: apiKey,
		event,
		distinct_id: getDistinctId(attr),
		timestamp: new Date().toISOString(),
		properties: {
			site_surface: 'scanner',
			path: window.location.pathname,
			first_channel: attr.first_channel || params.get('sh_ch') || 'direct',
			last_channel: attr.last_channel || params.get('sh_ch') || 'direct',
			first_landing: attr.first_landing || '',
			utm_source: params.get('utm_source') || attr.last_utm?.utm_source || '',
			utm_medium: params.get('utm_medium') || attr.last_utm?.utm_medium || '',
			utm_campaign: params.get('utm_campaign') || attr.last_utm?.utm_campaign || '',
			...extra,
		},
	});

	try {
		if (navigator.sendBeacon) {
			navigator.sendBeacon(`${host}/capture/`, new Blob([payload], { type: 'application/json' }));
		} else {
			void fetch(`${host}/capture/`, {
				method: 'POST',
				headers: { 'content-type': 'application/json' },
				body: payload,
				keepalive: true,
			}).catch(() => {});
		}
	} catch {
		// ignore telemetry transport errors
	}
}

/**
 * Record a strictly zero-PII `scanner_handoff_clicked` event with the chosen `handoff_mode` (`'backend' | 'blocks'`).
 */
export function trackHandoffClicked(
	report: Pick<ScanReport, 'platform' | 'grade' | 'score' | 'summary'>,
	mode: HandoffMode,
): void {
	trackScannerEvent('scanner_handoff_clicked', {
		handoff_mode: mode,
		platform: report.platform,
		grade: report.grade,
		score: report.score,
		critical_count: report.summary.critical,
		high_count: report.summary.high,
	});
}

/**
 * Append preserved `.sharable.work` UTMs, `sh_ch`, and optional `mode` (`backend` | `blocks`)
 * to `app.sharable.work/migrate?handoff=...` so scanner-driven sign-ups keep their full acquisition trail.
 */
export function decorateHandoffUrl(handoffUrl: string, mode?: HandoffMode): string {
	try {
		const u = new URL(handoffUrl);
		if (mode) {
			u.searchParams.set('mode', mode);
		}
		const attr = readAttribution();
		const pageParams = new URLSearchParams(typeof window !== 'undefined' ? window.location.search : '');
		const srcUtm = attr.last_utm ?? attr.first_utm ?? {};
		const keys = ['utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content', 'ref'] as const;
		for (const k of keys) {
			const val = pageParams.get(k) || srcUtm[k];
			if (val && !u.searchParams.has(k)) u.searchParams.set(k, val);
		}
		if (!u.searchParams.has('utm_source')) {
			u.searchParams.set('utm_source', 'scanner_web');
		}
		const ch = pageParams.get('sh_ch') || attr.last_channel;
		if (ch && !u.searchParams.has('sh_ch')) {
			u.searchParams.set('sh_ch', ch);
		}
		return u.toString();
	} catch {
		return handoffUrl;
	}
}
