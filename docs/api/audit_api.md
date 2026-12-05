# Audit Telemetry Sink API

When `telemetry.endpoint` (`HOLONOMY_TELEMETRY_ENDPOINT`) is configured, Holonomy's `AuditBroadcaster` drains its lock-free `AuditRingBuffer` in the background and posts event batches over HTTP/HTTPS outside the data path.

## Batch Delivery

### `POST <telemetry.endpoint>`
Delivers a batch of enriched audit events as a JSON array. If `telemetry.auth_token` (`HOLONOMY_TELEMETRY_TOKEN`) is configured, Holonomy sends `Authorization: Bearer <token>`.

**Request Payload (JSON Array of Objects):**
Each element in the array contains:
*   `timestamp` (ISO 8601 string): UTC time of execution.
*   `user_hash` (string): Anonymized identifier of the executing user.
*   `file_signature` (string): File identifier or signature of the accessed dataset.
*   `accessed_columns` (list of strings or null): Specific columns requested/processed.
*   `business_purpose` (string): Purpose provided by the caller.
*   `action` (string): `"READ"`, `"WRITE"`, or `"SHRED"`.
*   `license_status` (string): `"VALID"` or `"UNLICENSED"`.

**Response:** Any `2xx` HTTP status acknowledges the batch; non-`2xx` responses or network errors trigger bounded retries with exponential backoff.