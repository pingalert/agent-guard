"""Transport for the demo seeder: the control API with the local mock identity headers, the
host-published MinIO (AWS Signature V4, standard library only) and psql inside the compose
Postgres container through scripts/local_compose.py exec. Python 3 standard library only.

No secret is ever printed: the MinIO password is read from the generated deploy/local/.env and is
masked from every message this module produces."""

import datetime
import hashlib
import hmac
import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
API = os.environ.get("DEMO_API", "http://127.0.0.1:18080")
S3_ENDPOINT = "http://127.0.0.1:19000"
S3_BUCKET = "agent-guard-local"
S3_ACCESS_KEY = "local-minio"  # an identifier, not a credential (scripts/local_compose.py MINIO_ACCESS_KEY)
S3_REGION = "us-east-1"

_SECRETS = []


def mask(text):
    text = str(text)
    for value in _SECRETS:
        text = text.replace(value, "[REDACTED]")
    return re.sub(r"postgres(ql)?://[^\s'\"]+", "postgres://[REDACTED]", text)


class ApiError(Exception):
    def __init__(self, status, body, method, path):
        super().__init__(f"{method} {path} -> {status}: {mask(body)[:600]}")
        self.status, self.body = status, body


class Api:
    """The public control API addressed as one demo user (tenant, principal, role)."""

    def __init__(self, base=API, opener=None):
        self.base = base.rstrip("/")
        self.opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.calls = 0

    def request(self, who, method, path, body=None, headers=None, expect=(200, 201, 202, 204)):
        data = None if body is None else json.dumps(body, separators=(",", ":")).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("X-Ent-Local-Tenant", who["tenant"])
        req.add_header("X-Ent-Local-Principal", who["principal"])
        req.add_header("X-Ent-Local-Role", who["role"])
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        for key, value in (headers or {}).items():
            req.add_header(key, str(value))
        self.calls += 1
        try:
            with self.opener.open(req, timeout=60) as resp:
                status, raw = resp.status, resp.read()
        except urllib.error.HTTPError as err:
            status, raw = err.code, err.read()
        text = raw.decode("utf-8", "replace")
        if status not in expect:
            raise ApiError(status, text, method, path)
        if not text.strip():
            return status, None
        try:
            return status, json.loads(text)
        except ValueError:
            return status, text


def read_minio_secret(env_path=None):
    env_path = Path(env_path or ROOT / "deploy/local/.env")
    for line in env_path.read_text(encoding="ascii").splitlines():
        if line.startswith("LOCAL_MINIO_PASSWORD="):
            value = line.split("=", 1)[1].strip()
            _SECRETS.append(value)
            return value
    raise RuntimeError("LOCAL_MINIO_PASSWORD missing from deploy/local/.env (run scripts/local_compose.py init-env)")


class S3:
    """Path-style PUT/HEAD against the local MinIO with AWS Signature Version 4."""

    def __init__(self, secret, endpoint=S3_ENDPOINT, bucket=S3_BUCKET):
        self.secret, self.endpoint, self.bucket = secret, endpoint.rstrip("/"), bucket
        self.host = urllib.parse.urlsplit(self.endpoint).netloc
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _signed(self, method, key, payload=b""):
        now = datetime.datetime.now(datetime.timezone.utc)
        amz_date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        path = "/" + self.bucket + "/" + urllib.parse.quote(key, safe="/-_.~")
        payload_hash = hashlib.sha256(payload).hexdigest()
        headers = {"host": self.host, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date}
        signed = ";".join(sorted(headers))
        canonical = "\n".join([method, path, "", "".join(f"{k}:{headers[k]}\n" for k in sorted(headers)), signed, payload_hash])
        scope = f"{day}/{S3_REGION}/s3/aws4_request"
        to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
        k = ("AWS4" + self.secret).encode()
        for part in (day, S3_REGION, "s3", "aws4_request"):
            k = hmac.new(k, part.encode(), hashlib.sha256).digest()
        signature = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
        req = urllib.request.Request(self.endpoint + path, data=payload if method == "PUT" else None, method=method)
        for name, value in headers.items():
            if name != "host":
                req.add_header(name, value)
        req.add_header("Authorization", f"AWS4-HMAC-SHA256 Credential={S3_ACCESS_KEY}/{scope}, SignedHeaders={signed}, Signature={signature}")
        return req

    def head(self, key):
        try:
            with self.opener.open(self._signed("HEAD", key), timeout=30) as resp:
                return int(resp.headers.get("Content-Length", "-1"))
        except urllib.error.HTTPError as err:
            if err.code == 404:
                return None
            raise RuntimeError(f"MinIO HEAD {key} -> {err.code}") from None

    def put(self, key, payload):
        try:
            with self.opener.open(self._signed("PUT", key, payload), timeout=60) as resp:
                return resp.status
        except urllib.error.HTTPError as err:
            raise RuntimeError(f"MinIO PUT {key} -> {err.code}: {mask(err.read().decode('utf-8', 'replace'))[:300]}") from None


class Psql:
    """psql as the superuser inside the compose Postgres container (the channel scripts/seed_dev.sh
    uses); no database URL or password leaves the container."""

    def __init__(self, root=ROOT, runner=subprocess.run):
        self.cmd = ["python3", str(root / "scripts/local_compose.py"), "exec", "-T", "postgres",
                    "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-At", "-F", "\t", "-U", "postgres", "-d", "local_preview"]
        self.runner = runner

    def run(self, sql):
        result = self.runner(self.cmd, input=sql, text=True, capture_output=True, timeout=300)
        if result.returncode:
            raise RuntimeError("psql failed: " + mask(result.stderr.strip())[-800:])
        return [line.split("\t") for line in result.stdout.splitlines() if line != ""]


class Valkey:
    """valkey-cli inside the compose Valkey container; the password never leaves the container
    (VALKEYCLI_AUTH is set from the container's own VALKEY_PASSWORD, as scripts/smoke_local.sh does)."""

    def __init__(self, root=ROOT, runner=subprocess.run):
        self.root, self.runner = root, runner

    def cli(self, *args):
        for arg in args:
            if not re.fullmatch(r"[A-Za-z0-9:._-]+", arg):
                raise ValueError("unsafe valkey-cli argument")
        cmd = ["python3", str(self.root / "scripts/local_compose.py"), "exec", "-T", "valkey", "sh", "-c",
               'VALKEYCLI_AUTH="$VALKEY_PASSWORD" valkey-cli ' + " ".join(args)]
        result = self.runner(cmd, text=True, capture_output=True, timeout=60)
        if result.returncode:
            raise RuntimeError("valkey-cli failed: " + mask(result.stderr.strip())[-300:])
        return result.stdout.strip()


def sql_literal(value):
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, (dict, list)):
        value = json.dumps(value, separators=(",", ":"), sort_keys=True)
    return "'" + str(value).replace("'", "''") + "'"
