#!/usr/bin/env python3
"""Oracle Always Free A1 capacity hunter, one GitHub Actions run.

Each run tries for up to RUN_SECONDS (default 840 = 14 min), one attempt
at least 60s apart, alternating 2 OCPU/12GB and 1 OCPU/6GB, rotating
availability domains. Rotation is derived from epoch time so separate
runs continue roughly where the last left off. Exits 0 on capacity-only
failure (next scheduled run retries), 0 with a SUCCESS summary when the
instance exists, 1 on auth/quota/billing errors so the workflow fails
visibly instead of looping forever.

Secrets come from environment variables (GitHub Actions secrets):
OCI_TENANCY, OCI_USER, OCI_FINGERPRINT, OCI_REGION, OCI_PRIVATE_KEY,
SSH_PUBLIC_KEY. Nothing secret is printed.
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.parse
from datetime import datetime, timezone
from email.utils import format_datetime

RUN_SECONDS = int(os.environ.get("RUN_SECONDS", "840"))
SHAPES = [(2, 12), (1, 6)]


def log(msg):
    print(f"{datetime.now(timezone.utc).isoformat()} {msg}", flush=True)


class OciError(Exception):
    def __init__(self, status, body):
        self.status, self.body = status, body
        super().__init__(f"HTTP {status}: {body[:400]}")


class Client:
    def __init__(self):
        self.tenancy = os.environ["OCI_TENANCY"]
        self.region = os.environ.get("OCI_REGION", "us-chicago-1")
        self.key_id = "/".join(
            [self.tenancy, os.environ["OCI_USER"], os.environ["OCI_FINGERPRINT"]]
        )
        fd, self.key_file = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w") as f:
            f.write(os.environ["OCI_PRIVATE_KEY"])
        os.chmod(self.key_file, 0o600)

    def _sign(self, text):
        p = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", self.key_file],
            input=text.encode(), capture_output=True, timeout=30,
        )
        if p.returncode != 0:
            raise RuntimeError("openssl signing failed")
        return base64.b64encode(p.stdout).decode()

    def request(self, method, host, path, query=None, body_obj=None):
        qs = urllib.parse.urlencode(query or {})
        target = path + (f"?{qs}" if qs else "")
        body = json.dumps(body_obj).encode() if body_obj is not None else b""
        date = format_datetime(datetime.now(timezone.utc), usegmt=True)
        names = ["(request-target)", "host", "date"]
        lines = [f"(request-target): {method.lower()} {target}",
                 f"host: {host}", f"date: {date}"]
        headers = {"date": date, "accept": "application/json"}
        if body:
            digest = base64.b64encode(hashlib.sha256(body).digest()).decode()
            names += ["content-length", "content-type", "x-content-sha256"]
            lines += [f"content-length: {len(body)}",
                      "content-type: application/json",
                      f"x-content-sha256: {digest}"]
            headers["content-type"] = "application/json"
            headers["x-content-sha256"] = digest
        headers["authorization"] = (
            f'Signature version="1",keyId="{self.key_id}",'
            f'algorithm="rsa-sha256",headers="{" ".join(names)}",'
            f'signature="{self._sign(chr(10).join(lines))}"'
        )
        cmd = ["curl", "-sS", "--max-time", "60", "-X", method]
        for k, v in headers.items():
            cmd += ["-H", f"{k}: {v}"]
        if body:
            cmd += ["--data-binary", "@-"]
        cmd += ["-w", "\\n%{http_code}", f"https://{host}{target}"]
        p = subprocess.run(cmd, input=body or None, capture_output=True, timeout=90)
        if p.returncode != 0:
            raise ConnectionError(f"curl {p.returncode}")
        raw, _, code = p.stdout.rpartition(b"\\n")
        status = int(code.decode().strip() or "0")
        text = raw.decode(errors="replace")
        if status >= 400:
            raise OciError(status, text)
        return json.loads(text) if text.strip() else {}

    def iaas(self, method, path, query=None, body=None):
        return self.request(method, f"iaas.{self.region}.oraclecloud.com",
                            path, query, body)

    def identity(self, method, path, query=None, body=None):
        return self.request(method, f"identity.{self.region}.oraclecloud.com",
                            path, query, body)


def main():
    c = Client()
    tenancy = c.tenancy
    ads = sorted(
        a["name"] for a in c.identity(
            "GET", "/20160918/availabilityDomains", {"compartmentId": tenancy})
    )
    images = c.iaas("GET", "/20160918/images", {
        "compartmentId": tenancy, "operatingSystem": "Canonical Ubuntu",
        "operatingSystemVersion": "24.04", "shape": "VM.Standard.A1.Flex",
        "sortBy": "TIMECREATED", "sortOrder": "DESC"})
    image = next((i for i in images if "aarch64" in i.get("displayName", "")),
                 images[0])
    subnets = c.iaas("GET", "/20160918/subnets", {"compartmentId": tenancy})
    subnet = next((s for s in subnets
                   if s.get("displayName") == "subnet-oracle-free"),
                  next(s for s in subnets if not s.get("prohibitPublicIpOnVnic")))
    log(f"ADs={len(ads)} image={image.get('displayName')} subnet={subnet.get('displayName')}")

    deadline = time.time() + RUN_SECONDS
    attempt = 0
    while time.time() < deadline:
        slot = int(time.time() // 60) + attempt
        ocpus, memory = SHAPES[slot % 2]
        ad = ads[slot % len(ads)]
        started = time.time()
        try:
            existing = [i for i in c.iaas(
                "GET", "/20160918/instances", {"compartmentId": tenancy})
                if i.get("displayName") == "oracle-free-1"
                and i.get("lifecycleState") not in ("TERMINATED", "TERMINATING")]
            if existing:
                inst = existing[0]
                log(f"SUCCESS already exists state={inst.get('lifecycleState')} "
                    f"ad={inst.get('availabilityDomain')} shape={inst.get('shape')}")
                return 0
            inst = c.iaas("POST", "/20160918/instances", body={
                "compartmentId": tenancy,
                "availabilityDomain": ad,
                "displayName": "oracle-free-1",
                "shape": "VM.Standard.A1.Flex",
                "shapeConfig": {"ocpus": ocpus, "memoryInGBs": memory},
                "sourceDetails": {"sourceType": "image", "imageId": image["id"],
                                  "bootVolumeSizeInGBs": 50},
                "createVnicDetails": {"subnetId": subnet["id"],
                                      "assignPublicIp": True},
                "metadata": {"ssh_authorized_keys": os.environ["SSH_PUBLIC_KEY"]},
            })
            log(f"SUCCESS created id={inst.get('id')} ad={ad} {ocpus}/{memory}")
            return 0
        except OciError as e:
            text = e.body.lower()
            if "out of capacity" in text or "out of host capacity" in text:
                log(f"attempt {attempt + 1} {ad} {ocpus}/{memory} out of capacity")
            elif e.status == 429 or "too many requests" in text:
                log("rate limited; ending this run, next schedule retries")
                return 0
            else:
                log(f"FATAL HTTP {e.status}: {e.body[:400]}")
                return 1
        except ConnectionError as e:
            log(f"transient network error: {e}")
        attempt += 1
        wait = 60 - (time.time() - started)
        if wait > 0 and time.time() + wait < deadline:
            time.sleep(wait)
    log(f"run finished, {attempt} attempts, all capacity; next run retries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
