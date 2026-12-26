import { DEMO_VULNERABLE_PROJECT, FakeLovableServer } from '@sharable/lovable';
import { verifyMigrationHandoffToken } from '@sharable/scanner';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createScannerApp } from './app.ts';
import type { ScannerMetricEvent } from './telemetry.ts';

describe('Scanner HTTP API', () => {
	const fakeLovable = new FakeLovableServer([DEMO_VULNERABLE_PROJECT]);

	beforeAll(async () => {
		await fakeLovable.start();
	});

	afterAll(async () => {
		await fakeLovable.stop();
	});

	it('rejects private/metadata SSRF URLs with 400', async () => {
		const app = createScannerApp();
		const res = await app.request('/api/scan/url', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({ url: 'http://169.254.169.254/latest/meta-data/' }),
		});
		expect(res.status).toBe(400);
		const json = (await res.json()) as { error: string };
		expect(json.error).toBe('blocked_url');
	});

	it('runs demo scan, returns valid signed Sharable handoff URL, and serves JSON/MD/SARIF report permalinks', async () => {
		const app = createScannerApp({ handoffSecret: 'unit-secret', sharableAppUrl: 'https://app.sharable.work' });
		const res = await app.request('/api/scan/demo', { method: 'POST' });
		expect(res.status).toBe(200);
		const body = (await res.json()) as {
			report: { id: string; grade: string; findings: unknown[] };
			sharePath: string;
			handoffUrl: string;
		};
		expect(body.report.grade).toBe('F');
		expect(body.sharePath).toBe(`/r/${body.report.id}`);

		const handoffToken = new URL(body.handoffUrl).searchParams.get('handoff')!;
		const verified = verifyMigrationHandoffToken(handoffToken, 'unit-secret');
		expect(verified?.scanId).toBe(body.report.id);

		const sarifRes = await app.request(`/api/reports/${body.report.id}?format=sarif`);
		expect(sarifRes.status).toBe(200);
		const sarif = (await sarifRes.json()) as { version: string };
		expect(sarif.version).toBe('2.1.0');

		const mdRes = await app.request(`/api/reports/${body.report.id}?format=md`);
		expect(mdRes.status).toBe(200);
		expect(await mdRes.text()).toContain('Eliminated in Sharable');
	});

	it('lists and scans Lovable projects via FakeLovableServer MCP', async () => {
		const app = createScannerApp({ lovableMcpUrl: fakeLovable.mcpUrl });

		const listRes = await app.request('/api/scan/lovable', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({ apiKey: 'lov_demo' }),
		});
		expect(listRes.status).toBe(200);
		const listBody = (await listRes.json()) as { projects: { id: string }[] };
		expect(listBody.projects[0].id).toBe(DEMO_VULNERABLE_PROJECT.id);

		const scanRes = await app.request('/api/scan/lovable', {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({ apiKey: 'lov_demo', projectId: DEMO_VULNERABLE_PROJECT.id }),
		});
		expect(scanRes.status).toBe(200);
		const scanBody = (await scanRes.json()) as { report: { grade: string; metadata: { layersRun: string[] } } };
		expect(scanBody.report.grade).toBe('F');
		expect(scanBody.report.metadata.layersRun).toEqual(['live', 'static', 'live-db']);
	});

	it('emits strictly anonymous aggregate scan metrics with zero target URLs or PII', async () => {
		const captured: ScannerMetricEvent[] = [];
		const app = createScannerApp({
			onMetric: (evt) => captured.push(evt),
		});

		const res = await app.request('/api/scan/demo', { method: 'POST' });
		expect(res.status).toBe(200);
		expect(captured).toHaveLength(1);
		const props = captured[0].properties;
		expect(props.site_surface).toBe('scanner_api');
		expect(props.grade).toBe('F');
		expect(props.is_demo).toBe(true);
		expect(props.rule_ids.length).toBeGreaterThan(0);

		const serialized = JSON.stringify(captured[0]);
		expect(serialized).not.toContain(DEMO_VULNERABLE_PROJECT.previewUrl);
		expect(serialized).not.toContain(DEMO_VULNERABLE_PROJECT.name);
	});
});
