# Sharable Security Scanner API (`apps/api`)

Stateless Hono HTTP API for `scan.sharable.work`. Runs locally on Node (`src/dev.ts`) and in production on AWS Lambda Function URL / API Gateway HTTP API (`src/lambda.ts`).

## Local development

```sh
FAKE_LOVABLE=1 pnpm dev
```

When `REPORT_STORE_BUCKET` is unset, the API automatically falls back to `MemoryReportStore` for zero-config local development and unit tests.

## AWS Lambda Deployment & Persistent `/r/:id` Permalinks

By default, an in-memory store loses saved `/r/:id` security grade cards across Lambda cold starts and concurrent instances. To make `/r/:id` permalinks durable on Day 1, configure an S3 bucket via `REPORT_STORE_BUCKET`:

### Environment variables

| Variable                | Required              | Default                     | Description                                                                               |
| :---------------------- | :-------------------- | :-------------------------- | :---------------------------------------------------------------------------------------- |
| `REPORT_STORE_BUCKET`   | Recommended in Lambda | _(unset → in-memory)_       | S3 bucket name for durable `/r/:id` report persistence (`S3ReportStore`).                 |
| `AWS_REGION`            | When using S3         | `us-east-1`                 | AWS region hosting `REPORT_STORE_BUCKET` (automatically set by AWS Lambda).               |
| `REPORT_STORE_PREFIX`   | No                    | `reports/`                  | S3 object key prefix (`<prefix><scanId>.json`).                                           |
| `REPORT_STORE_ENDPOINT` | No                    | _(AWS S3)_                  | Optional custom S3-compatible endpoint (e.g. LocalStack, MinIO, R2).                      |
| `HANDOFF_SECRET`        | Yes (prod)            | dev fallback                | Shared HMAC-SHA256 secret used to sign `app.sharable.work/migrate?handoff=…` tokens.      |
| `SHARABLE_APP_URL`      | No                    | `https://app.sharable.work` | Target Sharable Studio URL for dual-mode handoff CTAs (`&mode=backend` / `&mode=blocks`). |
| `SCANNER_WEB_ORIGIN`    | No                    | `*`                         | Allowed CORS origin for the web frontend (e.g. `https://scan.sharable.work`).             |
| `POSTHOG_API_KEY`       | No                    | _(disabled)_                | Optional PostHog project key for anonymous aggregate scan counts (zero PII).              |

### Required Lambda IAM permissions

Attach a scoped policy to the Lambda execution role:

```json
{
	"Version": "2012-10-17",
	"Statement": [
		{
			"Effect": "Allow",
			"Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
			"Resource": "arn:aws:s3:::YOUR_REPORT_STORE_BUCKET/reports/*"
		}
	]
}
```

### TTL & S3 Lifecycle cleanup

`S3ReportStore` writes `x-amz-meta-expires-at` and an HTTP `Expires` header alongside the report JSON and enforces expiry on every read (default 7 days). To automatically reclaim expired objects in S3, add an S3 Lifecycle Expiration rule on prefix `reports/` matching your retention window (e.g. **7 days**).
