"""End-to-end check of portal-managed gateways against a deployed API (dev by default).

Run it yourself:  python scripts/e2e_gateways.py

Signs in as platform-admin with the password from Key Vault (your own `az`
login, held in memory, never printed). Adds one throw-away gateway to the
test customer, acts as that gateway with its one-time token (heartbeat and
poll), checks the list, then revokes it and checks it's locked out. The
gateway token is never printed. Revoked gateways stay listed (ids are never
reused).

Options (environment variables):
  CV360_API     API base URL (default: the dev API)
  CV360_TENANT  customer to test in (default: ui-test-01)
  CV360_VAULT   Key Vault holding admin-password (default: kv-cv360-dev)
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

API = os.environ.get("CV360_API", "https://ca-cv360-api-dev.whitetree-b4b60d11.australiaeast.azurecontainerapps.io").rstrip("/")
TENANT = os.environ.get("CV360_TENANT", "ui-test-01")
VAULT = os.environ.get("CV360_VAULT", "kv-cv360-dev")

results: list[tuple[bool, str]] = []


def call(method: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, object]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as err:
        raw = err.read()
        try:
            return err.code, json.loads(raw) if raw else None
        except ValueError:
            return err.code, raw.decode(errors="replace")


def check(ok: bool, what: str, got: object = "") -> bool:
    results.append((ok, what))
    print(f"  {'PASS' if ok else 'FAIL'}  {what}" + ("" if ok else f"   (got {got})"))
    return ok


def admin_password() -> str:
    az = shutil.which("az") or shutil.which("az.cmd")
    if not az:
        sys.exit("Azure CLI (az) not found - install it or run `az login` first.")
    out = subprocess.run(
        [az, "keyvault", "secret", "show", "--vault-name", VAULT, "-n", "admin-password", "--query", "value", "-o", "tsv"],
        capture_output=True, text=True,
    )
    if out.returncode != 0 or not out.stdout.strip():
        sys.exit(f"Couldn't read admin-password from {VAULT}. Run `az login` and try again.")
    return out.stdout.strip()


def heartbeat(gateway_id: str) -> dict:
    return {
        "gatewayId": gateway_id, "status": "HEALTHY", "coreService": "UP", "jobPoller": "UP",
        "pluginOrchestrator": "UP", "containerRuntime": "UP", "cpuUsage": 1.0, "memoryUsage": 1.0,
        "diskUsage": 1.0, "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def main() -> int:
    print(f"API: {API}\nCustomer: {TENANT}\n")
    status, body = call("POST", "/admin/v1/login", {"username": "platform-admin", "password": admin_password()})
    if not check(status == 200, "platform-admin signs in", status):
        return 1
    ptoken = body["accessToken"]
    base = f"/admin/v1/tenants/{TENANT}/gateways"
    gw_id = f"gw-e2e-{time.strftime('%Y%m%d%H%M%S')}"

    print("\n1. Add a gateway")
    status, body = call("POST", base, {"gatewayId": gw_id, "name": "E2E test gateway"}, ptoken)
    check(status == 200 and isinstance(body, dict) and body.get("status") == "NEVER_SEEN", "create -> 200, never seen", f"{status} {body if status != 200 else ''}")
    gw_token = body.get("apiToken", "") if isinstance(body, dict) else ""
    check(len(gw_token) >= 40, "one-time API token returned")
    status, _ = call("POST", base, {"gatewayId": gw_id, "name": "again"}, ptoken)
    check(status == 409, "same id again -> 409", status)

    print("\n2. The gateway signs in with its token (no API restart)")
    status, body = call("POST", "/gateway/v1/heartbeat", heartbeat(gw_id), gw_token)
    check(status == 200, "heartbeat -> 200", f"{status} {body}")
    status, body = call("POST", "/gateway/v1/jobs/poll", {"maxJobs": 1}, gw_token)
    check(status in (200, 204), "poll -> 200/204 (scoped to its customer)", f"{status} {body}")
    status, body = call("GET", base, token=ptoken)
    listed = {g["gatewayId"]: g for g in body} if isinstance(body, list) else {}
    check(listed.get(gw_id, {}).get("status") == "HEALTHY", "list shows it HEALTHY", listed.get(gw_id))
    check(all("apiToken" not in g for g in listed.values()), "list never shows tokens")
    scripts = [g for g in listed.values() if g["managedBy"] == "script"]
    print(f"        ({len(scripts)} script-managed gateway(s) also listed for {TENANT})")

    print("\n3. Revoke")
    status, body = call("POST", f"{base}/{gw_id}/revoke", token=ptoken)
    check(status == 200 and isinstance(body, dict) and body.get("isActive") is False, "revoke -> 200, inactive", f"{status} {body}")
    status, _ = call("POST", "/gateway/v1/heartbeat", heartbeat(gw_id), gw_token)
    check(status == 401, "revoked gateway's heartbeat -> 401", status)
    status, _ = call("POST", "/gateway/v1/jobs/poll", {"maxJobs": 1}, gw_token)
    check(status == 401, "revoked gateway's poll -> 401", status)

    failed = [what for ok, what in results if not ok]
    print(f"\n{len(results) - len(failed)} of {len(results)} checks passed.")
    if failed:
        print("Failed:\n  - " + "\n  - ".join(failed))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
