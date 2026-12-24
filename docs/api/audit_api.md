# Audit Telemetry Sink API

When `telemetry.endpoint` (`HOLONOMY_TELEMETRY_ENDPOINT`) is configured, Holonomy's `AuditBroadcaster` drains its lock-free `AuditRingBuffer` (default capacity: `1000` events, overflow-drop oldest) in the background (default batch size: `100`, flush interval: `500ms`, max retries: `3` with exponential backoff capped at `30s`) outside the data path.

## Supported Sinks

- **HTTP / HTTPS SaaS Sink (`http(s)://...`):** Posts JSON arrays via `POST <telemetry.endpoint>` with optional `Authorization: Bearer <token>`.
- **Local JSONL File Sink (`file:///.../audit.jsonl` or local path):** Appends strict newline-delimited JSON objects (one enriched event per line, `\n`-terminated). Parent directories are created automatically and files are created with `0600` permissions on Unix.
- **Stdout Sink (`"stdout"`):** Writes newline-delimited JSON objects to stdout.

### Synchronous & Exit Flush (`flush_audit()` / `atexit`)
For short-lived Python scripts using `LocalFile` or `Stdout` sinks:
- Call `holonomy.flush_audit()` explicitly to drain pending events immediately and return the flushed count.
- An automatic `atexit` hook flushes buffered local/stdout events on normal process exit (logging any flush error to `stderr`).
- For HTTP SaaS sinks, `flush_audit()` returns `0` without discarding queued events.

## Event Schema (`EnrichedAuditEvent`)

Each JSON event object contains:
*   `timestamp` (ISO 8601 string): UTC time of execution.
*   `user_hash` (string): Caller identity string recorded from `UserContext::identity()` (not hashed unless provided already hashed by the caller). In `declared` mode, passing `user_context="analyst"` scopes `principals=["analyst"]` while `user_hash` stays attributed to the ambient local user (e.g., `$USER`, `LOGNAME`, or `.git/config` email).
*   `trust_level` (string): One of `"declared"`, `"offline_signed"`, `"cloud_iam"`, `"verified_idp"`, or `"mock"`.
*   `file_signature` (string): Target URI or signature of the accessed dataset.
*   `accessed_columns` (list of strings or null): Specific columns requested/processed (`null` for `WRITE`).
*   `business_purpose` (string): Purpose provided by the caller.
*   `action` (string): `"READ"`, `"WRITE"`, or `"SHRED"`.
*   `license_status` (string): `"VALID"` or `"UNLICENSED"`.

### `POST <telemetry.endpoint>` (SaaS Sink)
Sends a JSON array of `EnrichedAuditEvent` objects with `Content-Type: application/json`. If `telemetry.auth_token` (`HOLONOMY_TELEMETRY_TOKEN`) is configured, Holonomy sends `Authorization: Bearer <token>`. Any `2xx` HTTP status acknowledges the batch; non-`2xx` responses or network errors trigger bounded retries (up to `3`) with exponential backoff. If all retries fail, `AuditBroadcaster` logs the dropped batch count, endpoint URL, and last HTTP/connection error to `stderr`. Pass `telemetry_endpoint=""` to `holonomy.init(...)` to explicitly disable an inherited lower-tier telemetry sink.