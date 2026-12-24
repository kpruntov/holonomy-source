import json
import subprocess
import sys
from pathlib import Path


def _run_py_isolated(script: str, cwd: Path):
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, (
        f"Subprocess failed (rc={proc.returncode}).\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
    return proc


def test_sql_catalog_s3_vended_cow_and_mor_e2e(tmp_path):
    from _policy_helpers import make_ed25519_keypair, write_signed_policy

    policy_dir = tmp_path / "policies"
    sk, pk = make_ed25519_keypair(bytes([95]) * 32)
    write_signed_policy(
        policy_dir,
        sk,
        {
            "version": "1.0",
            "principals": {
                "analyst": {"tag_masks": {"pii": "REDACT"}},
                "admin": {"tag_masks": {"pii": "PLAINTEXT"}},
            },
            "encryption": {"required_tags": ["pii"]},
        },
    )

    contract = {
        "name": "analytics.s3_orders",
        "version": "1.0",
        "columns": [
            {"name": "id", "type": "int64", "required": True},
            {"name": "cust_email", "type": "string", "required": False, "tags": ["pii"]},
            {"name": "email", "type": "string", "required": False, "tags": ["pii"]},
            {"name": "region", "type": "string", "required": False},
        ],
    }

    script = f"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from html import escape
import json
import threading
from types import SimpleNamespace
from urllib.parse import parse_qs, unquote, urlparse
import pyarrow as pa
import pyarrow.parquet as pq
from pyiceberg.catalog.sql import SqlCatalog
from pyiceberg.conversions import from_bytes
from pyiceberg.expressions import AlwaysTrue, EqualTo
from pyiceberg.manifest import DataFileContent, FileFormat
from pyiceberg.schema import Schema
from pyiceberg.types import LongType, NestedField, StringType
import holonomy

LOCK = threading.Lock()
OBJECTS = {{}}
MULTIPARTS = {{}}
UPLOAD_SEQ = 0
RECORDED_REQS = []


def _decode_aws_chunked(raw):
    out = bytearray()
    pos = 0
    while pos < len(raw):
        idx = raw.find(b"\\r\\n", pos)
        if idx == -1:
            break
        size_hex = raw[pos:idx].split(b";", 1)[0].strip()
        sz = int(size_hex, 16)
        pos = idx + 2
        if sz == 0:
            break
        out.extend(raw[pos : pos + sz])
        pos += sz + 2
    return bytes(out)


def _read_body(handler):
    te = handler.headers.get("Transfer-Encoding", "").lower()
    if "chunked" in te:
        out = bytearray()
        while True:
            size_line = handler.rfile.readline().split(b";")[0].strip()
            sz = int(size_line, 16)
            if sz == 0:
                while handler.rfile.readline() not in (b"\\r\\n", b"\\n", b""):
                    pass
                break
            out.extend(handler.rfile.read(sz))
            handler.rfile.read(2)
        raw = bytes(out)
    else:
        cl = int(handler.headers.get("Content-Length", "0") or "0")
        raw = handler.rfile.read(cl) if cl > 0 else b""
    sha = handler.headers.get("x-amz-content-sha256", "")
    if sha.startswith("STREAMING-"):
        return _decode_aws_chunked(raw)
    return raw


class MockS3Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    def _record(self):
        with LOCK:
            RECORDED_REQS.append((
                self.command,
                self.path,
                self.headers.get("Authorization"),
                self.headers.get("x-amz-security-token"),
            ))

    def _send(self, code, body=b"", headers=None):
        hdrs = dict(headers or {{}})
        cl = hdrs.pop("Content-Length", str(len(body)))
        self.send_response(code)
        self.send_header("Content-Length", str(cl))
        for k, v in hdrs.items():
            self.send_header(k, v)
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _parse_bucket_key(self):
        parsed = urlparse(self.path)
        raw = unquote(parsed.path).lstrip("/")
        if "/" in raw:
            bucket, key = raw.split("/", 1)
        else:
            bucket, key = raw, ""
        qs = parse_qs(parsed.query, keep_blank_values=True)
        return bucket, key, qs

    def do_HEAD(self):
        self._record()
        _bucket, key, _qs = self._parse_bucket_key()
        if not key:
            self._send(200)
            return
        full_key = f"{{_bucket}}/{{key}}"
        with LOCK:
            data = OBJECTS.get(full_key)
        if data is None:
            self._send(404)
        else:
            self._send(200, headers={{"Content-Length": str(len(data)), "ETag": '"e2e"', "Accept-Ranges": "bytes"}})

    def do_GET(self):
        self._record()
        bucket, key, qs = self._parse_bucket_key()
        if not key or "list-type" in qs:
            prefix = qs.get("prefix", [""])[0]
            with LOCK:
                matching = [(k[len(bucket) + 1:], len(v)) for k, v in sorted(OBJECTS.items()) if k.startswith(f"{{bucket}}/{{prefix}}")]
            contents = "".join(
                f"<Contents><Key>{{escape(k)}}</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified><ETag>\\"e2e\\"</ETag><Size>{{sz}}</Size></Contents>"
                for k, sz in matching
            )
            xml = (
                f'<?xml version="1.0" encoding="UTF-8"?>'
                f'<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                f'<Name>{{escape(bucket)}}</Name><Prefix>{{escape(prefix)}}</Prefix>'
                f'<KeyCount>{{len(matching)}}</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>'
                f'{{contents}}</ListBucketResult>'
            ).encode()
            self._send(200, xml, {{"Content-Type": "application/xml"}})
            return

        with LOCK:
            data = OBJECTS.get(f"{{bucket}}/{{key}}")
        if data is None:
            self._send(404)
            return
        rng = self.headers.get("Range")
        if rng and rng.startswith("bytes="):
            s_str, e_str = rng[6:].split("-", 1)
            if not s_str:
                suffix = int(e_str)
                start = max(0, len(data) - suffix)
                end = max(0, len(data) - 1)
            else:
                start = int(s_str)
                end = min(int(e_str), len(data) - 1) if e_str else len(data) - 1
            chunk = data[start : end + 1] if start <= end and start < len(data) else b""
            self._send(
                206,
                chunk,
                {{"Content-Range": f"bytes {{start}}-{{end}}/{{len(data)}}", "Accept-Ranges": "bytes", "ETag": '"e2e"'}},
            )
        else:
            self._send(200, data, {{"Accept-Ranges": "bytes", "ETag": '"e2e"'}})

    def do_POST(self):
        self._record()
        bucket, key, qs = self._parse_bucket_key()
        _body = _read_body(self)
        if "uploads" in qs:
            global UPLOAD_SEQ
            with LOCK:
                UPLOAD_SEQ += 1
                uid = f"py-mp-{{UPLOAD_SEQ}}"
                MULTIPARTS[uid] = {{}}
            xml = (
                f'<?xml version="1.0" encoding="UTF-8"?>'
                f'<InitiateMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                f'<Bucket>{{escape(bucket)}}</Bucket><Key>{{escape(key)}}</Key><UploadId>{{uid}}</UploadId>'
                f'</InitiateMultipartUploadResult>'
            ).encode()
            self._send(200, xml, {{"Content-Type": "application/xml"}})
        elif "uploadId" in qs:
            uid = qs["uploadId"][0]
            with LOCK:
                parts = MULTIPARTS.pop(uid, {{}})
                combined = b"".join(parts[p] for p in sorted(parts))
                OBJECTS[f"{{bucket}}/{{key}}"] = combined
            self._send(200, b'<CompleteMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>', {{"Content-Type": "application/xml"}})
        else:
            self._send(400)

    def do_PUT(self):
        self._record()
        bucket, key, qs = self._parse_bucket_key()
        body = _read_body(self)
        if "uploadId" in qs and "partNumber" in qs:
            uid = qs["uploadId"][0]
            part_num = int(qs["partNumber"][0])
            with LOCK:
                MULTIPARTS.setdefault(uid, {{}})[part_num] = body
            self._send(200, headers={{"ETag": f'"part-{{part_num}}"'}})
        else:
            with LOCK:
                OBJECTS[f"{{bucket}}/{{key}}"] = body
            self._send(200, headers={{"ETag": '"single-put"'}})

    def do_DELETE(self):
        self._record()
        bucket, key, qs = self._parse_bucket_key()
        _read_body(self)
        if "uploadId" in qs:
            with LOCK:
                MULTIPARTS.pop(qs["uploadId"][0], None)
            self._send(204)
        else:
            with LOCK:
                OBJECTS.pop(f"{{bucket}}/{{key}}", None)
            self._send(204)


server = ThreadingHTTPServer(("127.0.0.1", 0), MockS3Handler)
port = server.server_address[1]
t = threading.Thread(target=server.serve_forever, daemon=True)
t.start()

try:
    holonomy.init(
        kms_provider="mock",
        kms_key_id="mock-s3-e2e-key",
        policy_bucket={policy_dir.as_uri()!r},
        public_key={pk!r},
        identity_provider="mock",
        storage_endpoint=f"http://127.0.0.1:{{port}}",
    )

    catalog = SqlCatalog("local_s3", **{{
        "uri": f"sqlite:///{tmp_path / 's3_catalog.db'}",
        "warehouse": "s3://iceberg-e2e-bucket/warehouse",
        "s3.endpoint": f"http://127.0.0.1:{{port}}",
        "s3.access-key-id": "ASIAE2EPY",
        "s3.secret-access-key": "e2e-py-secret",
        "s3.session-token": "sts-py-wave4",
        "s3.region": "us-east-1",
        "s3.path-style-access": "true",
    }})
    catalog.create_namespace("analytics")

    v1_schema = Schema(
        NestedField(field_id=1, name="id", field_type=LongType(), required=True),
        NestedField(field_id=2, name="cust_email", field_type=StringType(), required=True),
    )
    table = catalog.create_table("analytics.s3_orders", schema=v1_schema)
    contract_str = {json.dumps(contract)!r}

    # 1. Encrypted PKMT1 append via vended S3 credentials
    batch1 = pa.record_batch({{"id": [10, 20, 30], "cust_email": ["a@s3.com", "b@s3.com", "c@s3.com"]}})
    res1 = holonomy.iceberg.append(
        table,
        batch1,
        purpose="etl",
        user_context="admin",
        contract_json=contract_str,
        key_material_format="pkmt1",
        master_key_id="mock-s3-e2e-key",
    )
    assert res1["total_records"] == 3
    data_s3_uri = res1["files"][0]["file_uri"]
    assert data_s3_uri.startswith("s3://iceberg-e2e-bucket/warehouse/")

    # Check manifest bounds: plaintext id (1) present, encrypted cust_email (2) omitted everywhere
    snap = table.current_snapshot()
    entries = [e for m in snap.manifests(table.io) for e in m.fetch_manifest_entry(table.io, discard_deleted=True)]
    assert from_bytes(LongType(), entries[0].data_file.lower_bounds[1]) == 10
    assert from_bytes(LongType(), entries[0].data_file.upper_bounds[1]) == 30
    assert 2 not in (entries[0].data_file.lower_bounds or {{}})
    assert 2 not in (entries[0].data_file.upper_bounds or {{}})
    assert 2 not in (entries[0].data_file.value_counts or {{}})
    assert 2 not in (entries[0].data_file.null_value_counts or {{}})

    # 2. Schema evolution + vended S3 CoW scans (analyst & admin)
    with table.update_schema() as upd:
        upd.rename_column("cust_email", "email")
        upd.add_column("region", StringType())
    table = catalog.load_table("analytics.s3_orders")

    tbl_analyst = holonomy.read_iceberg(
        table,
        row_filter=EqualTo("id", 20),
        purpose="reporting",
        user_context="analyst",
        contract_json=contract_str,
    )
    assert tbl_analyst.column("id").to_pylist() == [20]
    assert tbl_analyst.column("email").to_pylist() == ["***"]
    assert tbl_analyst.column("region").to_pylist() == [None]

    tbl_admin = holonomy.read_iceberg(
        table,
        purpose="audit",
        user_context="admin",
        contract_json=contract_str,
    )
    assert sorted(zip(tbl_admin.column("id").to_pylist(), tbl_admin.column("email").to_pylist())) == [
        (10, "a@s3.com"),
        (20, "b@s3.com"),
        (30, "c@s3.com"),
    ]

    # 3. MoR scan over S3 with positional delete stored in MockS3
    pos_buf = pa.BufferOutputStream()
    pos_schema = pa.schema([
        pa.field("file_path", pa.string(), nullable=False, metadata={{"PARQUET:field_id": "2147483546"}}),
        pa.field("pos", pa.int64(), nullable=False, metadata={{"PARQUET:field_id": "2147483545"}}),
    ])
    pq.write_table(pa.table({{"file_path": [data_s3_uri], "pos": [1]}}, schema=pos_schema), pos_buf)
    del_key = "warehouse/analytics/s3_orders/del/pos-1.parquet"
    with LOCK:
        OBJECTS[f"iceberg-e2e-bucket/{{del_key}}"] = pos_buf.getvalue().to_pybytes()
    del_uri = f"s3://iceberg-e2e-bucket/{{del_key}}"

    orig_scan = table.scan
    def mor_scan(**kwargs):
        tasks = list(orig_scan(**kwargs).plan_files())
        del_desc = SimpleNamespace(file_path=del_uri, file_format=FileFormat.PARQUET, content=DataFileContent.POSITION_DELETES, equality_ids=[])
        return SimpleNamespace(plan_files=lambda: [SimpleNamespace(file=t.file, delete_files=[del_desc], residual=AlwaysTrue()) for t in tasks])

    mor_tbl = SimpleNamespace(name=table.name, location=table.location, schema=table.schema, properties=table.properties, io=table.io, scan=mor_scan)
    tbl_mor = holonomy.read_iceberg(mor_tbl, purpose="audit", user_context="admin", contract_json=contract_str)
    assert tbl_mor.column("id").to_pylist() == [10, 30]
    assert tbl_mor.column("email").to_pylist() == ["a@s3.com", "c@s3.com"]

    # 3b. MoR equality delete over S3 (deletes id=30 via EQUALITY_DELETES on field_id=1)
    eq_buf = pa.BufferOutputStream()
    eq_schema = pa.schema([pa.field("id", pa.int64(), nullable=False, metadata={{"PARQUET:field_id": "1"}})])
    pq.write_table(pa.table({{"id": [30]}}, schema=eq_schema), eq_buf)
    eq_key = "warehouse/analytics/s3_orders/del/eq-1.parquet"
    with LOCK:
        OBJECTS[f"iceberg-e2e-bucket/{{eq_key}}"] = eq_buf.getvalue().to_pybytes()
    eq_uri = f"s3://iceberg-e2e-bucket/{{eq_key}}"
    def eq_mor_scan(**kwargs):
        tasks = list(orig_scan(**kwargs).plan_files())
        eq_desc = SimpleNamespace(file_path=eq_uri, file_format=FileFormat.PARQUET, content=DataFileContent.EQUALITY_DELETES, equality_ids=[1])
        return SimpleNamespace(plan_files=lambda: [SimpleNamespace(file=t.file, delete_files=[del_desc, eq_desc], residual=AlwaysTrue()) for t in tasks])
    del_desc = SimpleNamespace(file_path=del_uri, file_format=FileFormat.PARQUET, content=DataFileContent.POSITION_DELETES, equality_ids=[])
    eq_mor_tbl = SimpleNamespace(name=table.name, location=table.location, schema=table.schema, properties=table.properties, io=table.io, scan=eq_mor_scan)
    tbl_eq = holonomy.read_iceberg(eq_mor_tbl, purpose="audit", user_context="admin", contract_json=contract_str)
    assert tbl_eq.column("id").to_pylist() == [10]

    # 3c. M2: caller row_filter on protected column must fail closed even when tasks=[] (manifest/empty pruned)
    empty_pruned_tbl = SimpleNamespace(
        name=table.name,
        location=table.location,
        schema=table.schema,
        properties=table.properties,
        io=table.io,
        scan=lambda **kwargs: SimpleNamespace(row_filter=kwargs.get("row_filter", AlwaysTrue()), plan_files=lambda: []),
    )
    try:
        holonomy.iceberg.scan(
            empty_pruned_tbl,
            columns=["id"],
            row_filter=EqualTo("email", "a@s3.com"),
            purpose="reporting",
            user_context="analyst",
            contract_json=contract_str,
        )
        raise AssertionError("Expected RuntimeError on empty/pruned oracle filter")
    except RuntimeError as exc:
        assert "Access Denied" in str(exc)

    # 4. Single-snapshot atomic overwrite over S3
    batch2 = pa.record_batch({{"id": [99], "email": ["overwritten@s3.com"], "region": ["eu-central-1"]}})
    res2 = holonomy.write_iceberg(table, batch2, mode="overwrite", purpose="etl", user_context="admin", contract_json=contract_str)
    assert res2["operation"] == "overwrite"
    tbl_over = holonomy.read_iceberg(table, purpose="audit", user_context="admin", contract_json=contract_str)
    assert tbl_over.column("id").to_pylist() == [99]
    assert tbl_over.column("email").to_pylist() == ["overwritten@s3.com"]
    assert tbl_over.column("region").to_pylist() == ["eu-central-1"]

    # Verify Holonomy Rust requests carried valid vended SigV4 headers & both writes and GETs ran
    with LOCK:
        parquet_reqs = [r for r in RECORDED_REQS if ".parquet" in r[1]]
    assert any(r[0] in ("POST", "PUT") for r in parquet_reqs), "Expected S3 write requests"
    assert any(r[0] == "GET" for r in parquet_reqs), "Expected S3 GET read requests"
    for r in parquet_reqs:
        auth = r[2] or ""
        assert auth.startswith("AWS4-HMAC-SHA256 "), f"Expected SigV4 auth, got: {{auth}}"
        assert "ASIAE2EPY/" in auth and "/us-east-1/s3/aws4_request" in auth, f"Unexpected credential scope: {{auth}}"
        assert "SignedHeaders=" in auth and "x-amz-security-token" in auth, f"Missing security token in SignedHeaders: {{auth}}"
        assert r[3] == "sts-py-wave4", f"Missing STS token header on {{r}}"
finally:
    server.shutdown()
    server.server_close()
"""
    _run_py_isolated(script, cwd=tmp_path)


def test_bidirectional_spark_trino_pkmt1_crypto_interop(tmp_path):
    from _policy_helpers import make_ed25519_keypair, write_signed_policy

    policy_dir = tmp_path / "policies"
    sk, pk = make_ed25519_keypair(bytes([96]) * 32)
    write_signed_policy(
        policy_dir,
        sk,
        {
            "version": "1.0",
            "principals": {
                "analyst": {"tag_masks": {"pii": "REDACT"}},
                "admin": {"tag_masks": {"pii": "PLAINTEXT"}},
            },
            "encryption": {"required_tags": ["pii"]},
        },
    )

    contract = {
        "name": "analytics.pkmt1_interop",
        "version": "1.0",
        "columns": [
            {"name": "id", "type": "int64", "required": True},
            {"name": "email", "type": "string", "required": True, "tags": ["pii"]},
        ],
    }

    script = f"""
import base64
import json
from pathlib import Path
from urllib.parse import unquote, urlparse
import pyarrow as pa
import pyarrow.parquet as pq
import pyarrow.parquet.encryption as pe
from pyiceberg.catalog.sql import SqlCatalog
from pyiceberg.manifest import DataFile, DataFileContent, FileFormat
from pyiceberg.schema import Schema
from pyiceberg.typedef import Record
from pyiceberg.types import LongType, NestedField, StringType
import holonomy


class MockParquetKmsClient(pe.KmsClient):
    \"\"\"Matches Holonomy MockKmsProvider wrapping (`kms_wrapped:` + raw DEK bytes).\"\"\"

    def wrap_key(self, key_bytes: bytes, master_key_identifier: str) -> str:
        return base64.b64encode(b"kms_wrapped:" + key_bytes).decode("ascii")

    def unwrap_key(self, wrapped_key: str, master_key_identifier: str) -> bytes:
        assert master_key_identifier == master_key_id, (
            f"Expected master_key_identifier={{master_key_id!r}}, got {{master_key_identifier!r}}"
        )
        raw = base64.b64decode(wrapped_key.encode("ascii"))
        if not raw.startswith(b"kms_wrapped:"):
            raise ValueError("Invalid mock KMS ciphertext prefix")
        return raw[len(b"kms_wrapped:") :]


master_key_id = "spark-interop-key-v1"
crypto_factory = pe.CryptoFactory(lambda _conn_cfg: MockParquetKmsClient())
kms_conn = pe.KmsConnectionConfig()

holonomy.init(
    kms_provider="mock",
    kms_key_id=master_key_id,
    policy_bucket={policy_dir.as_uri()!r},
    public_key={pk!r},
    identity_provider="mock",
)

warehouse = Path({str(tmp_path / "warehouse")!r})
warehouse.mkdir(parents=True, exist_ok=True)
catalog = SqlCatalog("local", **{{
    "uri": f"sqlite:///{tmp_path / 'catalog.db'}",
    "warehouse": str(warehouse),
}})
catalog.create_namespace("analytics")

schema = Schema(
    NestedField(field_id=1, name="id", field_type=LongType(), required=True),
    NestedField(field_id=2, name="email", field_type=StringType(), required=True),
)
table = catalog.create_table("analytics.pkmt1_interop", schema=schema)
contract_str = {json.dumps(contract)!r}

# Direction A: Holonomy writes PKMT1 Iceberg data file -> PyArrow/Spark/Trino decrypts via PKMT1 KmsClient
batch_a = pa.record_batch({{"id": [1, 2], "email": ["holonomy1@x.com", "holonomy2@x.com"]}})
res_a = holonomy.iceberg.append(
    table,
    batch_a,
    purpose="etl",
    user_context="admin",
    contract_json=contract_str,
    key_material_format="pkmt1",
    master_key_id=master_key_id,
)
holonomy_file_path = Path(unquote(urlparse(res_a["files"][0]["file_uri"]).path))
raw_bytes = holonomy_file_path.read_bytes()
assert raw_bytes[:4] == b"PAR1" and raw_bytes[-4:] == b"PAR1"
assert b'"keyMaterialType":"PKMT1"' in raw_bytes
assert b'"internalStorage":true' in raw_bytes
assert master_key_id.encode() in raw_bytes
# Verify PII is ciphertext at rest: plaintext emails absent and key-free read fails while footer metadata is readable
assert b"holonomy1@x.com" not in raw_bytes
assert b"holonomy2@x.com" not in raw_bytes
assert pq.read_metadata(holonomy_file_path).num_rows == 2
try:
    pq.read_table(holonomy_file_path)
    raise AssertionError("Reading PKMT1 encrypted columns without KMS keys must fail")
except Exception:
    pass

dec_props = crypto_factory.file_decryption_properties(kms_conn)
pyarrow_read_a = pq.read_table(holonomy_file_path, decryption_properties=dec_props)
assert pyarrow_read_a.column("id").to_pylist() == [1, 2]
assert pyarrow_read_a.column("email").to_pylist() == ["holonomy1@x.com", "holonomy2@x.com"]
assert pyarrow_read_a.schema.field("id").metadata.get(b"PARQUET:field_id") == b"1"
assert pyarrow_read_a.schema.field("email").metadata.get(b"PARQUET:field_id") == b"2"

# Direction B: External Spark/Trino (PyArrow CryptoFactory PKMT1) writes file -> Holonomy reads & masks
ext_schema = pa.schema([
    pa.field("id", pa.int64(), nullable=False, metadata={{"PARQUET:field_id": "1"}}),
    pa.field("email", pa.string(), nullable=False, metadata={{"PARQUET:field_id": "2"}}),
])
ext_table = pa.table({{"id": [3, 4], "email": ["spark@x.com", "trino@x.com"]}}, schema=ext_schema)
ext_dir = Path(unquote(urlparse(table.location()).path)) / "data"
ext_dir.mkdir(parents=True, exist_ok=True)
ext_path = ext_dir / "external-spark-pkmt1.parquet"

enc_cfg = pe.EncryptionConfiguration(
    footer_key=master_key_id,
    column_keys={{master_key_id: ["email"]}},
    plaintext_footer=True,
    double_wrapping=False,
    internal_key_material=True,
)
enc_props = crypto_factory.file_encryption_properties(kms_conn, enc_cfg)
pq.write_table(ext_table, ext_path, encryption_properties=enc_props)

ext_uri = ext_path.resolve().as_uri()
df = DataFile.from_args(
    _table_format_version=table.metadata.format_version,
    content=DataFileContent.DATA,
    file_path=ext_uri,
    file_format=FileFormat.PARQUET,
    partition=Record(),
    record_count=2,
    file_size_in_bytes=ext_path.stat().st_size,
    spec_id=table.metadata.default_spec_id,
)
with table.transaction() as tx:
    with tx.update_snapshot().fast_append() as fast_append:
        fast_append.append_data_file(df)

# Read BOTH Holonomy-written and external Spark/Trino-written PKMT1 files together in one table scan!
tbl_analyst = holonomy.read_iceberg(table, purpose="reporting", user_context="analyst", contract_json=contract_str)
pairs_analyst = sorted(zip(tbl_analyst.column("id").to_pylist(), tbl_analyst.column("email").to_pylist()))
assert pairs_analyst == [(1, "***"), (2, "***"), (3, "***"), (4, "***")]

tbl_admin = holonomy.read_iceberg(table, purpose="audit", user_context="admin", contract_json=contract_str)
pairs_admin = sorted(zip(tbl_admin.column("id").to_pylist(), tbl_admin.column("email").to_pylist()))
assert pairs_admin == [
    (1, "holonomy1@x.com"),
    (2, "holonomy2@x.com"),
    (3, "spark@x.com"),
    (4, "trino@x.com"),
]

# Negative test: External PyArrow double_wrapping=True file must fail closed on Holonomy read
dw_table = catalog.create_table("analytics.pkmt1_double_wrapped", schema=schema)
dw_dir = Path(unquote(urlparse(dw_table.location()).path)) / "data"
dw_dir.mkdir(parents=True, exist_ok=True)
dw_path = dw_dir / "external-double-wrapped.parquet"
dw_cfg = pe.EncryptionConfiguration(
    footer_key=master_key_id,
    column_keys={{master_key_id: ["email"]}},
    plaintext_footer=True,
    double_wrapping=True,
    internal_key_material=True,
)
pq.write_table(ext_table, dw_path, encryption_properties=crypto_factory.file_encryption_properties(kms_conn, dw_cfg))
with dw_table.transaction() as tx:
    with tx.update_snapshot().fast_append() as fast_append:
        fast_append.append_data_file(
            DataFile.from_args(
                _table_format_version=dw_table.metadata.format_version,
                content=DataFileContent.DATA,
                file_path=dw_path.resolve().as_uri(),
                file_format=FileFormat.PARQUET,
                partition=Record(),
                record_count=2,
                file_size_in_bytes=dw_path.stat().st_size,
                spec_id=dw_table.metadata.default_spec_id,
            )
        )
try:
    holonomy.read_iceberg(dw_table, purpose="audit", user_context="admin", contract_json=contract_str)
    raise AssertionError("Expected failure on doubleWrapping=true external PKMT1 file")
except Exception as exc:
    assert "doubleWrapping" in str(exc) or "Invalid key metadata" in str(exc)
"""
    _run_py_isolated(script, cwd=tmp_path)
