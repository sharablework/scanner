import { afterEach, describe, expect, it, vi } from 'vitest';
import { decorateHandoffUrl, trackHandoffClicked } from './telemetry.ts';

describe('Web Scanner telemetry & dual-mode handoff URLs', () => {
	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('decorateHandoffUrl appends mode=backend or mode=blocks and preserves UTMs', () => {
		vi.stubGlobal('window', {
			location: {
				hostname: 'scan.sharable.work',
				pathname: '/r/scan_1',
				search: '?utm_source=hn&utm_campaign=launch&sh_ch=hackernews',
			},
		});
		vi.stubGlobal('document', { cookie: '' });

		const base = 'https://app.sharable.work/migrate?handoff=abc.def';
		const backendUrl = new URL(decorateHandoffUrl(base, 'backend'));
		expect(backendUrl.searchParams.get('handoff')).toBe('abc.def');
		expect(backendUrl.searchParams.get('mode')).toBe('backend');
		expect(backendUrl.searchParams.get('utm_source')).toBe('hn');
		expect(backendUrl.searchParams.get('utm_campaign')).toBe('launch');
		expect(backendUrl.searchParams.get('sh_ch')).toBe('hackernews');

		const blocksUrl = new URL(decorateHandoffUrl(base, 'blocks'));
		expect(blocksUrl.searchParams.get('handoff')).toBe('abc.def');
		expect(blocksUrl.searchParams.get('mode')).toBe('blocks');
		expect(blocksUrl.searchParams.get('utm_source')).toBe('hn');
	});

	it('trackHandoffClicked records scanner_handoff_clicked with handoff_mode and zero PII', async () => {
		const sentBodies: string[] = [];
		vi.stubGlobal('window', {
			location: {
				hostname: 'scan.sharable.work',
				pathname: '/r/scan_1',
				search: '',
			},
		});
		vi.stubGlobal('document', { cookie: '' });
		vi.stubGlobal('localStorage', {
			getItem: () => null,
			setItem: () => {},
		});
		vi.stubGlobal('navigator', {
			sendBeacon: vi.fn((_url: string, blob: Blob) => {
				void blob.text().then((t) => sentBodies.push(t));
				return true;
			}),
		});

		const report = {
			platform: 'lovable-vite' as const,
			grade: 'F' as const,
			score: 25,
			summary: {
				total: 3,
				critical: 2,
				high: 1,
				medium: 0,
				low: 0,
				info: 0,
				headline: '2 critical issues found.',
			},
		};

		trackHandoffClicked(report, 'backend');
		trackHandoffClicked(report, 'blocks');
		await new Promise((r) => setTimeout(r, 10));

		expect(sentBodies).toHaveLength(2);
		const first = JSON.parse(sentBodies[0]) as { event: string; properties: Record<string, unknown> };
		const second = JSON.parse(sentBodies[1]) as { event: string; properties: Record<string, unknown> };
		expect(first.event).toBe('scanner_handoff_clicked');
		expect(first.properties.handoff_mode).toBe('backend');
		expect(first.properties.platform).toBe('lovable-vite');
		expect(first.properties.grade).toBe('F');
		expect(first.properties.target).toBeUndefined();

		expect(second.event).toBe('scanner_handoff_clicked');
		expect(second.properties.handoff_mode).toBe('blocks');
	});
});
