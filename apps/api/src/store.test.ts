import type { ScanReport } from '@sharable/scanner';
import { describe, expect, it, vi } from 'vitest';
import {
	createDefaultReportStore,
	createSigV4S3Client,
	MemoryReportStore,
	type S3ClientLike,
	type S3ObjectData,
	S3ReportStore,
	type StoredReport,
	signAwsV4S3Request,
} from './store.ts';

function sampleStoredReport(overrides: Partial<StoredReport> = {}): StoredReport {
	const report: ScanReport = {
		id: 'scan_abc123',
		scannedAt: '2026-12-30T00:00:00.000Z',
		target: 'https://demo.lovable.app',
		appName: 'Demo App',
		platform: 'lovable-vite',
		sourceKind: 'url',
		score: 40,
		grade: 'D',
		summary: {
			total: 1,
			critical: 1,
			high: 0,
			medium: 0,
			low: 0,
			info: 0,
			headline: '1 critical security issue found.',
		},
		findings: [],
		metadata: {
			layersRun: ['live'],
			filesInspected: 0,
			bundlesInspected: 1,
			tablesInspected: 1,
			warnings: [],
		},
	};
	const now = Date.now();
	return {
		report,
		handoffUrl: 'https://app.sharable.work/migrate?handoff=tok',
		createdAt: now,
		expiresAt: now + 60_000,
		...overrides,
	};
}

describe('ReportStore', () => {
	it('MemoryReportStore stores, retrieves, and expires entries by TTL', async () => {
		const store = new MemoryReportStore();
		const active = sampleStoredReport();
		await store.put(active);
		expect(await store.get(active.report.id)).toEqual(active);

		const expired = sampleStoredReport({
			report: { ...active.report, id: 'scan_expired' },
			expiresAt: Date.now() - 1000,
		});
		await store.put(expired);
		expect(await store.get('scan_expired')).toBeNull();
	});

	it('S3ReportStore puts and gets reports with TTL metadata using mocked S3 client', async () => {
		const objects = new Map<string, S3ObjectData>();
		const mockClient: S3ClientLike = {
			putObject: vi.fn(async (params) => {
				objects.set(`${params.bucket}/${params.key}`, {
					body: params.body,
					metadata: params.metadata,
				});
			}),
			getObject: vi.fn(async ({ bucket, key }) => objects.get(`${bucket}/${key}`) ?? null),
			deleteObject: vi.fn(async ({ bucket, key }) => {
				objects.delete(`${bucket}/${key}`);
			}),
		};

		const store = new S3ReportStore({
			bucket: 'sharable-scanner-reports',
			prefix: 'reports',
			client: mockClient,
		});

		const entry = sampleStoredReport();
		await store.put(entry);

		expect(mockClient.putObject).toHaveBeenCalledWith(
			expect.objectContaining({
				bucket: 'sharable-scanner-reports',
				key: 'reports/scan_abc123.json',
				contentType: 'application/json; charset=utf-8',
				expires: new Date(entry.expiresAt),
				metadata: {
					'created-at': String(entry.createdAt),
					'expires-at': String(entry.expiresAt),
				},
			}),
		);

		const loaded = await store.get('scan_abc123');
		expect(loaded).toEqual(entry);
		expect(await store.get('scan_missing')).toBeNull();
	});

	it('S3ReportStore enforces TTL expiry from metadata or body and triggers cleanup', async () => {
		const deleteObject = vi.fn(async () => {});
		const expiredEntry = sampleStoredReport({ expiresAt: Date.now() - 5_000 });
		const mockClient: S3ClientLike = {
			putObject: vi.fn(async () => {}),
			getObject: vi.fn(async () => ({
				body: JSON.stringify(expiredEntry),
				metadata: { 'expires-at': String(expiredEntry.expiresAt) },
			})),
			deleteObject,
		};

		const store = new S3ReportStore({ bucket: 'test-bucket', client: mockClient });
		expect(await store.get('scan_abc123')).toBeNull();
		expect(deleteObject).toHaveBeenCalledWith({
			bucket: 'test-bucket',
			key: 'reports/scan_abc123.json',
		});

		// Also enforces body expiresAt even when S3 metadata header is absent
		const bodyExpiredClient: S3ClientLike = {
			putObject: vi.fn(async () => {}),
			getObject: vi.fn(async () => ({ body: JSON.stringify(expiredEntry) })),
			deleteObject: vi.fn(async () => {}),
		};
		const store2 = new S3ReportStore({ bucket: 'test-bucket', client: bodyExpiredClient });
		expect(await store2.get('scan_abc123')).toBeNull();
		expect(bodyExpiredClient.deleteObject).toHaveBeenCalledTimes(1);
	});

	it('S3ReportStore rejects unsafe report IDs and tolerates corrupt JSON', async () => {
		const mockClient: S3ClientLike = {
			putObject: vi.fn(async () => {}),
			getObject: vi.fn(async () => ({ body: '{not-json' })),
		};
		const store = new S3ReportStore({ bucket: 'test-bucket', client: mockClient });

		expect(await store.get('../secret')).toBeNull();
		expect(await store.get('a/b')).toBeNull();
		expect(mockClient.getObject).not.toHaveBeenCalled();

		await expect(
			store.put(sampleStoredReport({ report: { ...sampleStoredReport().report, id: '../escape' } })),
		).rejects.toThrow(/invalid id/i);

		expect(await store.get('scan_corrupt')).toBeNull();
	});

	it('signAwsV4S3Request & createSigV4S3Client sign S3 PUT/GET with SigV4 headers and handle 404', async () => {
		const requests: { url: string; method?: string; headers: Record<string, string>; body?: string }[] = [];
		const fakeFetch: typeof fetch = async (input, init) => {
			const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
			const headers = (init?.headers ?? {}) as Record<string, string>;
			requests.push({ url, method: init?.method, headers, body: init?.body as string | undefined });
			if (init?.method === 'PUT') {
				return new Response(null, { status: 200 });
			}
			if (url.includes('missing.json')) {
				return new Response('<Error><Code>NoSuchKey</Code></Error>', { status: 404 });
			}
			const stored = sampleStoredReport();
			return new Response(JSON.stringify(stored), {
				status: 200,
				headers: {
					'content-type': 'application/json',
					'x-amz-meta-expires-at': String(stored.expiresAt),
				},
			});
		};

		const client = createSigV4S3Client({
			region: 'us-west-2',
			fetch: fakeFetch,
			credentials: () => ({
				accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
				secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
				sessionToken: 'temp-lambda-token',
			}),
		});

		const store = new S3ReportStore({ bucket: 'my-reports-bucket', client });
		const entry = sampleStoredReport();
		await store.put(entry);

		expect(requests[0].method).toBe('PUT');
		expect(requests[0].url).toBe('https://my-reports-bucket.s3.us-west-2.amazonaws.com/reports/scan_abc123.json');
		expect(requests[0].headers.authorization).toMatch(
			/^AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE\/\d{8}\/us-west-2\/s3\/aws4_request, SignedHeaders=.*, Signature=[0-9a-f]{64}$/,
		);
		expect(requests[0].headers['x-amz-security-token']).toBe('temp-lambda-token');
		expect(requests[0].headers['x-amz-meta-expires-at']).toBe(String(entry.expiresAt));
		expect(requests[0].headers.expires).toBe(new Date(entry.expiresAt).toUTCString());

		const hit = await store.get('scan_abc123');
		expect(hit?.report.id).toBe('scan_abc123');
		expect(await store.get('missing')).toBeNull();

		// Path-style URL when custom endpoint is configured (LocalStack / MinIO / R2)
		const signedCustom = signAwsV4S3Request({
			method: 'GET',
			bucket: 'local-bucket',
			key: 'reports/scan_1.json',
			region: 'us-east-1',
			endpoint: 'http://localhost:4566',
			credentials: { accessKeyId: 'test', secretAccessKey: 'test' },
			now: new Date('2026-12-30T12:00:00.000Z'),
		});
		expect(signedCustom.url).toBe('http://localhost:4566/local-bucket/reports/scan_1.json');
		expect(signedCustom.headers['x-amz-date']).toBe('20261230T120000Z');
	});

	it('createDefaultReportStore selects S3ReportStore when REPORT_STORE_BUCKET is set and MemoryReportStore otherwise', () => {
		const mem = createDefaultReportStore({});
		expect(mem).toBeInstanceOf(MemoryReportStore);

		const s3 = createDefaultReportStore({
			REPORT_STORE_BUCKET: 'prod-scanner-reports',
			AWS_REGION: 'us-east-2',
		});
		expect(s3).toBeInstanceOf(S3ReportStore);
	});
});
