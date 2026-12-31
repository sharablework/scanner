import { createHash, createHmac } from 'node:crypto';
import type { ScanReport } from '@sharable/scanner';

export interface StoredReport {
	report: ScanReport;
	handoffUrl: string;
	createdAt: number;
	expiresAt: number;
}

export interface ReportStore {
	put(entry: StoredReport): Promise<void>;
	get(id: string): Promise<StoredReport | null>;
}

const SAFE_REPORT_ID_RE = /^[a-zA-Z0-9_-]{1,128}$/;
const EMPTY_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

/** In-memory report store with automatic TTL expiration (used for local dev and tests). */
export class MemoryReportStore implements ReportStore {
	private readonly items = new Map<string, StoredReport>();

	constructor(private readonly maxEntries = 2_000) {}

	async put(entry: StoredReport): Promise<void> {
		this.prune();
		if (this.items.size >= this.maxEntries) {
			const oldest = this.items.keys().next().value;
			if (oldest) this.items.delete(oldest);
		}
		this.items.set(entry.report.id, entry);
	}

	async get(id: string): Promise<StoredReport | null> {
		const hit = this.items.get(id);
		if (!hit) return null;
		if (hit.expiresAt < Date.now()) {
			this.items.delete(id);
			return null;
		}
		return hit;
	}

	private prune(): void {
		const now = Date.now();
		for (const [k, v] of this.items) {
			if (v.expiresAt < now) this.items.delete(k);
		}
	}
}

export interface S3Credentials {
	accessKeyId: string;
	secretAccessKey: string;
	sessionToken?: string;
}

export interface S3PutObjectParams {
	bucket: string;
	key: string;
	body: string;
	contentType: string;
	expires?: Date;
	metadata?: Record<string, string>;
}

export interface S3ObjectData {
	body: string;
	metadata?: Record<string, string>;
}

export interface S3ClientLike {
	putObject(params: S3PutObjectParams): Promise<void>;
	getObject(params: { bucket: string; key: string }): Promise<S3ObjectData | null>;
	deleteObject?(params: { bucket: string; key: string }): Promise<void>;
}

export interface S3ReportStoreOptions {
	bucket: string;
	region?: string;
	/** Object key prefix (defaults to `reports/`). */
	prefix?: string;
	/** Optional S3-compatible endpoint override (e.g. LocalStack, MinIO, R2). */
	endpoint?: string;
	/** Injectable S3 client (useful for unit tests or wrapping `@aws-sdk/client-s3`). */
	client?: S3ClientLike;
	/** Injectable fetch for the built-in lightweight SigV4 client. */
	fetch?: typeof fetch;
	/** Injectable AWS credentials provider (defaults to reading `AWS_*` env vars per request). */
	credentials?: () => S3Credentials;
}

function encodeRfc3986(segment: string): string {
	return encodeURIComponent(segment).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function sha256Hex(data: string | Uint8Array): string {
	return createHash('sha256').update(data).digest('hex');
}

function hmac(key: string | Buffer, data: string): Buffer {
	return createHmac('sha256', key).update(data).digest();
}

function formatAmzDate(date: Date): { amzDate: string; dateStamp: string } {
	const iso = date.toISOString().replace(/[:-]|\.\d{3}/g, '');
	return { amzDate: iso, dateStamp: iso.slice(0, 8) };
}

export function resolveEnvAwsCredentials(env: NodeJS.ProcessEnv = process.env): S3Credentials {
	const accessKeyId = env.AWS_ACCESS_KEY_ID?.trim();
	const secretAccessKey = env.AWS_SECRET_ACCESS_KEY?.trim();
	const sessionToken = env.AWS_SESSION_TOKEN?.trim() || undefined;
	if (!accessKeyId || !secretAccessKey) {
		throw new Error('Missing AWS credentials (AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY) for S3ReportStore.');
	}
	return { accessKeyId, secretAccessKey, sessionToken };
}

export interface SignedS3Request {
	url: string;
	headers: Record<string, string>;
}

/**
 * Compute an AWS Signature Version 4 signed HTTP request for S3 (`PutObject` / `GetObject` / `DeleteObject`).
 * Zero external runtime dependencies — ideal for fast AWS Lambda cold starts.
 */
export function signAwsV4S3Request(opts: {
	method: 'GET' | 'PUT' | 'DELETE';
	bucket: string;
	key: string;
	region: string;
	endpoint?: string;
	body?: string;
	extraHeaders?: Record<string, string>;
	credentials: S3Credentials;
	now?: Date;
}): SignedS3Request {
	const encodedKey = opts.key.replace(/^\/+/, '').split('/').map(encodeRfc3986).join('/');

	let url: URL;
	if (opts.endpoint) {
		const base = opts.endpoint.replace(/\/+$/, '');
		url = new URL(`${base}/${encodeRfc3986(opts.bucket)}/${encodedKey}`);
	} else {
		url = new URL(`https://${opts.bucket}.s3.${opts.region}.amazonaws.com/${encodedKey}`);
	}

	const { amzDate, dateStamp } = formatAmzDate(opts.now ?? new Date());
	const payloadHash = opts.body !== undefined && opts.body.length > 0 ? sha256Hex(opts.body) : EMPTY_SHA256;

	const rawHeaders: Record<string, string> = {
		host: url.host,
		'x-amz-content-sha256': payloadHash,
		'x-amz-date': amzDate,
		...(opts.credentials.sessionToken ? { 'x-amz-security-token': opts.credentials.sessionToken } : {}),
	};

	if (opts.extraHeaders) {
		for (const [k, v] of Object.entries(opts.extraHeaders)) {
			rawHeaders[k.toLowerCase()] = v.trim();
		}
	}

	const sortedNames = Object.keys(rawHeaders).sort();
	const canonicalHeaders = sortedNames.map((name) => `${name}:${rawHeaders[name].replace(/\s+/g, ' ')}\n`).join('');
	const signedHeaders = sortedNames.join(';');
	const canonicalRequest = [opts.method, url.pathname, '', canonicalHeaders, signedHeaders, payloadHash].join('\n');

	const scope = `${dateStamp}/${opts.region}/s3/aws4_request`;
	const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256Hex(canonicalRequest)].join('\n');

	const kDate = hmac(`AWS4${opts.credentials.secretAccessKey}`, dateStamp);
	const kRegion = hmac(kDate, opts.region);
	const kService = hmac(kRegion, 's3');
	const kSigning = hmac(kService, 'aws4_request');
	const signature = createHmac('sha256', kSigning).update(stringToSign).digest('hex');

	const headers: Record<string, string> = {
		...rawHeaders,
		authorization: `AWS4-HMAC-SHA256 Credential=${opts.credentials.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
	};
	// `host` is derived by fetch from the URL; omit it from outgoing Fetch API headers to avoid runtime warnings.
	delete headers.host;

	return { url: url.toString(), headers };
}

/**
 * Lightweight zero-dependency S3 client backed by Node's native `fetch` and AWS SigV4.
 */
export function createSigV4S3Client(opts: {
	region: string;
	endpoint?: string;
	fetch?: typeof fetch;
	credentials?: () => S3Credentials;
}): S3ClientLike {
	const fetchImpl = opts.fetch ?? globalThis.fetch;
	const getCreds = opts.credentials ?? (() => resolveEnvAwsCredentials());

	return {
		async putObject(params) {
			const extraHeaders: Record<string, string> = {
				'content-type': params.contentType,
			};
			if (params.expires) {
				extraHeaders.expires = params.expires.toUTCString();
			}
			if (params.metadata) {
				for (const [k, v] of Object.entries(params.metadata)) {
					extraHeaders[`x-amz-meta-${k.toLowerCase()}`] = v;
				}
			}
			const signed = signAwsV4S3Request({
				method: 'PUT',
				bucket: params.bucket,
				key: params.key,
				region: opts.region,
				endpoint: opts.endpoint,
				body: params.body,
				extraHeaders,
				credentials: getCreds(),
			});
			const res = await fetchImpl(signed.url, {
				method: 'PUT',
				headers: signed.headers,
				body: params.body,
			});
			if (!res.ok) {
				const detail = await res.text().catch(() => '');
				throw new Error(`S3 PutObject failed (${res.status}): ${detail.slice(0, 200)}`);
			}
		},

		async getObject(params) {
			const signed = signAwsV4S3Request({
				method: 'GET',
				bucket: params.bucket,
				key: params.key,
				region: opts.region,
				endpoint: opts.endpoint,
				credentials: getCreds(),
			});
			const res = await fetchImpl(signed.url, {
				method: 'GET',
				headers: signed.headers,
			});
			if (res.status === 404) return null;
			if (!res.ok) {
				const detail = await res.text().catch(() => '');
				throw new Error(`S3 GetObject failed (${res.status}): ${detail.slice(0, 200)}`);
			}
			const metadata: Record<string, string> = {};
			res.headers.forEach((value, key) => {
				if (key.toLowerCase().startsWith('x-amz-meta-')) {
					metadata[key.toLowerCase().slice('x-amz-meta-'.length)] = value;
				}
			});
			return {
				body: await res.text(),
				metadata,
			};
		},

		async deleteObject(params) {
			const signed = signAwsV4S3Request({
				method: 'DELETE',
				bucket: params.bucket,
				key: params.key,
				region: opts.region,
				endpoint: opts.endpoint,
				credentials: getCreds(),
			});
			const res = await fetchImpl(signed.url, {
				method: 'DELETE',
				headers: signed.headers,
			});
			if (!res.ok && res.status !== 404) {
				const detail = await res.text().catch(() => '');
				throw new Error(`S3 DeleteObject failed (${res.status}): ${detail.slice(0, 200)}`);
			}
		},
	};
}

/**
 * Durable S3-backed report store for AWS Lambda deployments.
 * Persists `/r/:id` security grade cards across cold starts and concurrent instances,
 * enforcing TTL expiry on read and attaching `x-amz-meta-expires-at` + `Expires` metadata.
 */
export class S3ReportStore implements ReportStore {
	private readonly bucket: string;
	private readonly prefix: string;
	private readonly client: S3ClientLike;

	constructor(opts: S3ReportStoreOptions) {
		this.bucket = opts.bucket;
		const cleaned = (opts.prefix ?? 'reports/').replace(/^\/+/, '');
		this.prefix = cleaned === '' ? '' : cleaned.endsWith('/') ? cleaned : `${cleaned}/`;
		this.client =
			opts.client ??
			createSigV4S3Client({
				region: opts.region ?? process.env.AWS_REGION ?? process.env.AWS_DEFAULT_REGION ?? 'us-east-1',
				endpoint: opts.endpoint,
				fetch: opts.fetch,
				credentials: opts.credentials,
			});
	}

	private objectKey(id: string): string {
		return `${this.prefix}${id}.json`;
	}

	async put(entry: StoredReport): Promise<void> {
		if (!SAFE_REPORT_ID_RE.test(entry.report.id)) {
			throw new Error(`Refusing to store report with invalid id "${entry.report.id}".`);
		}
		await this.client.putObject({
			bucket: this.bucket,
			key: this.objectKey(entry.report.id),
			body: JSON.stringify(entry),
			contentType: 'application/json; charset=utf-8',
			expires: new Date(entry.expiresAt),
			metadata: {
				'created-at': String(entry.createdAt),
				'expires-at': String(entry.expiresAt),
			},
		});
	}

	async get(id: string): Promise<StoredReport | null> {
		if (!SAFE_REPORT_ID_RE.test(id)) return null;
		const key = this.objectKey(id);
		const obj = await this.client.getObject({ bucket: this.bucket, key });
		if (!obj) return null;

		const metaExpires = obj.metadata?.['expires-at'] ? Number(obj.metadata['expires-at']) : Number.NaN;
		if (Number.isFinite(metaExpires) && metaExpires < Date.now()) {
			void this.client.deleteObject?.({ bucket: this.bucket, key }).catch(() => {});
			return null;
		}

		try {
			const parsed = JSON.parse(obj.body) as StoredReport;
			if (!parsed || typeof parsed !== 'object' || !parsed.report?.id) return null;
			if (typeof parsed.expiresAt === 'number' && parsed.expiresAt < Date.now()) {
				void this.client.deleteObject?.({ bucket: this.bucket, key }).catch(() => {});
				return null;
			}
			return parsed;
		} catch {
			return null;
		}
	}
}

/**
 * Resolve the default report store from environment variables:
 * uses `S3ReportStore` when `REPORT_STORE_BUCKET` is configured (AWS Lambda production),
 * and falls back cleanly to `MemoryReportStore` for local development and tests.
 */
export function createDefaultReportStore(env: NodeJS.ProcessEnv = process.env): ReportStore {
	const bucket = env.REPORT_STORE_BUCKET?.trim();
	if (bucket) {
		return new S3ReportStore({
			bucket,
			region: env.AWS_REGION?.trim() || env.AWS_DEFAULT_REGION?.trim() || 'us-east-1',
			prefix: env.REPORT_STORE_PREFIX?.trim() || 'reports/',
			endpoint: env.REPORT_STORE_ENDPOINT?.trim() || undefined,
		});
	}
	return new MemoryReportStore();
}
