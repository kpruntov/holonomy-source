# Cookbook: Apache Arrow Flight & Edge Streaming

Holonomy does **not** ship or host a Flight server binary. Instead, teams that already run an [Apache Arrow Flight](https://arrow.apache.org/docs/format/Flight.html) server in Python can compose Holonomy directly inside `do_put` and `do_get` using zero-copy Arrow `RecordBatch` streams.

## Why Pair Holonomy with Arrow Flight?

- **Zero-copy handoff:** `holonomy.scan(...)` and `holonomy.scan_iceberg(...)` return a `pyarrow.RecordBatchReader` that wraps directly in `pyarrow.flight.RecordBatchStream`.
- **Bounded-memory ingestion:** `holonomy.Writer` validates batches against your data contract, encrypts sensitive columns, and streams uniform `8 MiB` multipart chunks (`131,072`-row groups) to S3/R2 or local storage without buffering the entire file in RAM.
- **Zero-decryption edge gateways (Regulated IoT):** Configure an edge Flight ingestion node with a write-only `age` X25519 public recipient key (`age1...`) so the gateway can seal telemetry batches into encrypted Parquet without ever holding the private decryption key.

## Producer Pattern: Flight `do_put` with Regulated-IoT Write-Only `age`

On an edge collector or IoT ingestion gateway, pass only the public `age1...` recipient key (no private key file on the device). Even if the edge node is compromised, previously ingested Parquet files cannot be decrypted on the host.

```python
import pyarrow.flight as fl
import holonomy

# Edge gateway holds ONLY the public age recipient key (write-only sealing).
holonomy.init(
    kms_provider="age",
    kms_credential="age1examplepublicrecipientkey...",  # replace with real recipient key
    policy_bucket="file:///etc/holonomy/policies",
    public_key="<64-hex-policy-ed25519-public-key>",
    identity_provider="signed_token",
    auth_public_key="<64-hex-auth-ed25519-public-key>",  # must differ from policy public_key
)


class EncryptedFlightServer(fl.FlightServerBase):
    def do_put(self, context, descriptor, reader, writer):
        # e.g. descriptor.path = [b"s3://lake/telemetry/part-0.parquet", b"iot_ingest"]
        target = descriptor.path[0].decode("utf-8")
        purpose = (
            descriptor.path[1].decode("utf-8")
            if len(descriptor.path) > 1
            else "iot_ingest"
        )
        caller_token = context.peer_identity().decode("utf-8") or None

        with holonomy.Writer(
            target,
            user_context=caller_token,
            purpose=purpose,
        ) as h_writer:
            for chunk in reader:
                # Skip metadata-only Flight chunks.
                if chunk.data is not None:
                    # Fails closed before upload/audit if schema or contract rules fail.
                    h_writer.write_batch(chunk.data)
```

> **Security note:** On a write-only `age` node, `holonomy.read()`, `holonomy.scan()`, and `holonomy verify-erasure` fail closed because no private identity key is present. Decrypting telemetry happens only on an isolated analytics service that mounts the `age` private identity (`kms_key_file`).

## Consumer Pattern: Flight `do_get` with Governed `scan()`

On your analytics Flight server (backed by AWS/GCP/Vault KMS or an `age` private identity), forward the caller's verified JWT/token directly to `holonomy.scan(...)` and stream the masked, decrypted Arrow batches back over Flight:

```python
import pyarrow.flight as fl
import holonomy


class GovernedQueryFlightServer(fl.FlightServerBase):
    def do_get(self, context, ticket):
        payload = ticket.ticket.decode("utf-8")  # e.g. "s3://lake/telemetry/|analytics"
        target_uri, purpose = payload.split("|", 1)

        # Forward caller credential so RBAC, masking, and audit logs bind to the real user.
        auth_token = context.peer_identity().decode("utf-8") or None
        reader = holonomy.scan(
            target_uri,
            user_context=auth_token,
            purpose=purpose,
        )
        return fl.RecordBatchStream(reader)
```

For Apache Iceberg tables, replace `holonomy.scan(...)` with `holonomy.scan_iceberg(table, purpose=purpose, user_context=auth_token)`.

## Operational Tips

- **KMS call efficiency:** Keep the default `policy_cache_ttl_secs=900` and `dek_cache_ttl_secs=900` (15 minutes) on long-lived Flight servers and expose `holonomy.kms_stats()` on your metrics endpoint to monitor cache hit ratios.
- **Clean abort on client disconnect:** When a Flight client drops mid-stream in `do_put`, exiting the `with holonomy.Writer(...)` block with an exception deterministically aborts the S3/R2 multipart upload or removes the local `.holonomy_tmp` file.
- **Graceful shutdown:** Call `holonomy.flush_audit()` in your Flight server shutdown handler to persist buffered local JSONL audit records.
