import type { ScanReport } from '@sharable/scanner';

/**
 * Strictly anonymous, zero-PII aggregate metrics emitted by the hosted Scanner API.
 * Never includes target URLs, repository names, app names, Supabase URLs, tokens, or customer data.
 */
export interface ScannerMetricEvent {
	event: 'scanner_api_scan_completed';
	properties: {
		site_surface: 'scanner_api';
		source_kind: ScanReport['sourceKind'];
		platform: ScanReport['platform'];
		grade: ScanReport['grade'];
		score: number;
		total_findings: number;
		critical_count: number;
		high_count: number;
		medium_count: number;
		low_count: number;
		info_count: number;
		layers_run: string[];
		rule_ids: string[];
		is_demo: boolean;
	};
}

export interface ApiTelemetryOptions {
	posthogApiKey?: string;
	posthogHost?: string;
	fetch?: typeof fetch;
	onMetric?: (event: ScannerMetricEvent) => void;
}

export function buildAnonymousScanMetric(report: ScanReport, isDemo: boolean): ScannerMetricEvent {
	const uniqueRules = [...new Set(report.findings.map((f) => f.ruleId))].slice(0, 30);
	return {
		event: 'scanner_api_scan_completed',
		properties: {
			site_surface: 'scanner_api',
			source_kind: report.sourceKind,
			platform: report.platform,
			grade: report.grade,
			score: report.score,
			total_findings: report.summary.total,
			critical_count: report.summary.critical,
			high_count: report.summary.high,
			medium_count: report.summary.medium,
			low_count: report.summary.low,
			info_count: report.summary.info,
			layers_run: report.metadata.layersRun,
			rule_ids: uniqueRules,
			is_demo: isDemo,
		},
	};
}

export function createApiTelemetry(opts: ApiTelemetryOptions = {}) {
	const apiKey = opts.posthogApiKey ?? process.env.POSTHOG_API_KEY ?? '';
	const host = (opts.posthogHost ?? process.env.POSTHOG_HOST ?? 'https://us.i.posthog.com').replace(/\/+$/, '');
	const fetchImpl = opts.fetch ?? globalThis.fetch;

	return {
		recordScan(report: ScanReport, isDemo: boolean): void {
			const metric = buildAnonymousScanMetric(report, isDemo);
			if (opts.onMetric) {
				try {
					opts.onMetric(metric);
				} catch {
					// Never fail a scan due to telemetry callbacks
				}
			}
			if (!apiKey || !fetchImpl) return;
			void fetchImpl(`${host}/capture/`, {
				method: 'POST',
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify({
					api_key: apiKey,
					event: metric.event,
					distinct_id: 'scanner-api',
					timestamp: new Date().toISOString(),
					properties: metric.properties,
				}),
			}).catch(() => {});
		},
	};
}
