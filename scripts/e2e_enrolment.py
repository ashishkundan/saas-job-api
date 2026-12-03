"""End-to-end check of gateway enrolment files against a deployed API (dev by default).

Run it yourself:  python scripts/e2e_enrolment.py

Signs in as platform-admin with the password from Key Vault (your own `az`
login, held in memory, never printed). On the test customer it adds one
throw-away gateway, issues its enrolment file and opens it with the gateway
installer's own code (certificate-discovery-engine
deploy/gateway-installer/enrolment.py, found next to this repo). Then it
checks the registry login in the file can pull plugins but not push, uses the
file's API token as the gateway, and revokes the gateway. No token, password
or passphrase is printed. The customer's registry token gw-<customer> stays
(one per customer, reused by later enrolments).

Options (environment variables):
  CV360_API        API base URL (default: the dev API)
  CV360_TENANT     customer to test in (default: ui-test-01)
  CV360_VAULT      Key Vault holding admin-password (default: kv-cv360-dev)
  CV360_INSTALLER  path to the installer's enrolment.py
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

API = os.environ.get("CV360_API", "https://ca-cv360-api-dev.whitetree-b4b60d11.australiaeast.azurecontainerapps.io").rstrip("/")
TENANT = os.environ.get("CV360_TENANT", "ui-test-01")
VAULT = os.environ.get("CV360_VAULT", "kv-cv360-dev")
INSTALLER = Path(os.environ.get(
    "CV360_INSTALLER",
    Path(__file__).resolve().parents[2] / "certificate-discovery-engine" / "deploy" / "gateway-installer" / "enrolment.py",
))

results: list[tuple[bool, str]] = []


def call(method: str, url: str, body: dict | None = None, token: str | None = None, basic: tuple[str, str] | None = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url if url.startswith("http") else API + url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if basic:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{basic[0]}:{basic[1]}".encode()).decode())
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as err:
        raw = err.read()
        try:
            return err.code, json.loads(raw) if raw else None
        except ValueError:
            return err.code, raw.decode(errors="replace")[:200]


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


def load_installer():
    if not INSTALLER.is_file():
        sys.exit(f"Installer code not found at {INSTALLER} (set CV360_INSTALLER).")
    spec = importlib.util.spec_from_file_location("installer_enrolment", INSTALLER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def registry_access(registry: str, username: str, password: str, action: str) -> tuple[int, list]:
    """Ask the registry for a token for one action on the tls-scanner repo;
    returns (status, granted actions)."""
    host, _, path = registry.partition("/")
    scope = f"repository:{path}/tls-scanner:{action}"
    url = f"https://{host}/oauth2/token?" + urllib.parse.urlencode({"service": host, "scope": scope})
    status, body = call("GET", url, basic=(username, password))
    if status != 200 or not isinstance(body, dict) or "access_token" not in body:
        return status, []
    claims_b64 = body["access_token"].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(claims_b64 + "=" * (-len(claims_b64) % 4)))
    return status, [a for entry in claims.get("access", []) for a in entry.get("actions", [])]


def heartbeat(gateway_id: str) -> dict:
    return {
        "gatewayId": gateway_id, "status": "HEALTHY", "coreService": "UP", "jobPoller": "UP",
        "pluginOrchestrator": "UP", "containerRuntime": "UP", "cpuUsage": 1.0, "memoryUsage": 1.0,
        "diskUsage": 1.0, "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def main() -> int:
    installer = load_installer()
    print(f"API: {API}\nCustomer: {TENANT}\nInstaller code: {INSTALLER}\n")
    status, body = call("POST", "/admin/v1/login", {"username": "platform-admin", "password": admin_password()})
    if not check(status == 200, "platform-admin signs in", status):
        return 1
    ptoken = body["accessToken"]
    base = f"/admin/v1/tenants/{TENANT}/gateways"
    gw = f"gw-e2e-enrol-{time.strftime('%Y%m%d%H%M%S')}"

    print("\n1. Add a gateway and issue its enrolment file")
    status, body = call("POST", base, {"gatewayId": gw, "name": "E2E enrolment test"}, ptoken)
    check(status == 200, "add gateway -> 200", status)
    status, enrol = call("POST", f"{base}/{gw}/enrolment", token=ptoken)
    if not check(status == 200 and isinstance(enrol, dict), "issue enrolment file -> 200", f"{status} {enrol}"):
        return 1
    doc, passphrase = enrol["enrolment"], enrol["passphrase"]
    check(enrol["fileName"] == f"enrolment-{gw}.cv360", "file name enrolment-<gateway>.cv360")

    print("\n2. The installer's own code reads the file")
    header = installer.read_header(doc)
    check(header["gatewayId"] == gw and header["tenantId"] == TENANT, "header: gateway and customer")
    check(header["saasUrl"] == API, "header: SaaS URL is this API", header["saasUrl"])
    print(f"        registry {header['registry']}, re-enrol before {header['registryPasswordExpires']}, file valid until {header['expiresAt'][:10]}")
    secret = installer.open_secrets(doc, passphrase)
    check(all(secret.get(k) for k in ("apiToken", "registryUsername", "registryPassword", "trustedRoot")), "opened with the passphrase: all four secrets present")
    check(json.loads(secret["trustedRoot"])["signed"]["_type"] == "root", "trust root is a TUF root.json")
    try:
        installer.open_secrets(doc, installer.new_passphrase())
        check(False, "wrong passphrase is refused")
    except installer.EnrolmentError:
        check(True, "wrong passphrase is refused")

    print("\n3. The registry login pulls plugins but can't push")
    status, granted = registry_access(header["registry"], secret["registryUsername"], secret["registryPassword"], "pull")
    check(status == 200 and "pull" in granted, f"{secret['registryUsername']} may pull", f"{status} {granted}")
    status, granted = registry_access(header["registry"], secret["registryUsername"], secret["registryPassword"], "push")
    check("push" not in granted, f"{secret['registryUsername']} may NOT push", f"{status} {granted}")

    print("\n4. The file's API token works as the gateway")
    status, _ = call("POST", "/gateway/v1/heartbeat", heartbeat(gw), secret["apiToken"])
    check(status == 200, "heartbeat with the file's token -> 200", status)
    status, _ = call("POST", "/gateway/v1/jobs/poll", {"maxJobs": 1}, secret["apiToken"])
    check(status in (200, 204), "poll -> 200/204", status)
    status, listed = call("GET", base, token=ptoken)
    row = next((g for g in listed if g["gatewayId"] == gw), {}) if isinstance(listed, list) else {}
    check(row.get("status") == "HEALTHY", "list shows it HEALTHY", row)

    print("\n5. Clean up")
    status, _ = call("POST", f"{base}/{gw}/revoke", token=ptoken)
    check(status == 200, "revoke -> 200", status)
    status, _ = call("POST", "/gateway/v1/heartbeat", heartbeat(gw), secret["apiToken"])
    check(status == 401, "revoked gateway is locked out -> 401", status)

    failed = [what for ok, what in results if not ok]
    print(f"\n{len(results) - len(failed)} of {len(results)} checks passed.")
    if failed:
        print("Failed:\n  - " + "\n  - ".join(failed))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
