"""End-to-end check of customer logins against a deployed API (dev by default).

Run it yourself:  python scripts/e2e_customer_logins.py

It signs in as platform-admin with the password from Key Vault (read with
your own `az` login, held in memory, never printed), then works through the
customer-login rules on one existing customer (default ui-test-01) with two
new throw-away users. Their passwords are random and never printed. At the
end both users are disabled (users can't be deleted).

Options (environment variables):
  CV360_API     API base URL (default: the dev API)
  CV360_TENANT  customer to test in (default: ui-test-01)
  CV360_VAULT   Key Vault holding admin-password (default: kv-cv360-dev)

Exit code 0 = every check passed.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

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


def expect(status: int, wanted: int, what: str, body: object = None) -> bool:
    return check(status == wanted, f"{what} -> {wanted}", f"{status} {body}")


def login(username: str, password: str) -> tuple[int, dict]:
    status, body = call("POST", "/admin/v1/login", {"username": username, "password": password})
    return status, body if isinstance(body, dict) else {}


def new_password() -> str:
    return "E2e-" + secrets.token_urlsafe(18)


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


def main() -> int:
    print(f"API: {API}\nCustomer: {TENANT}\n")
    status, platform = login("platform-admin", admin_password())
    if not check(status == 200, "platform-admin signs in", status):
        return 1
    ptoken = platform["accessToken"]

    sfx = time.strftime("%Y%m%d%H%M%S")
    admin_name, viewer_name = f"e2e-admin-{sfx}@{TENANT}.test", f"e2e-viewer-{sfx}@{TENANT}.test"
    admin_temp, viewer_temp = new_password(), new_password()

    print("\n1. Platform admin creates a customer admin")
    status, body = call("POST", f"/admin/v1/tenants/{TENANT}/users",
                        {"username": admin_name, "role": "tenant_admin", "temporaryPassword": admin_temp}, ptoken)
    expect(status, 200, "create customer admin", body)
    admin_id = body.get("userId") if isinstance(body, dict) else None
    check(isinstance(body, dict) and body.get("mustChangePassword") is True, "new account must change its password", body)
    status, body = call("POST", f"/admin/v1/tenants/{TENANT}/users",
                        {"username": admin_name, "role": "tenant_viewer", "temporaryPassword": new_password()}, ptoken)
    expect(status, 409, "same username again", body)

    print("\n2. First sign-in with the temporary password")
    status, body = login(admin_name, admin_temp)
    expect(status, 200, "customer admin signs in with temporary password", body)
    check(body.get("mustChangePassword") is True, "login says mustChangePassword", body)
    atoken = body.get("accessToken", "")
    status, body = call("GET", f"/admin/v1/tenants/{TENANT}", token=atoken)
    check(status == 403 and isinstance(body, dict) and body.get("error") == "PASSWORD_CHANGE_REQUIRED",
          "anything else is blocked until the password changes -> 403 PASSWORD_CHANGE_REQUIRED", f"{status} {body}")
    admin_pw = new_password()
    status, body = call("POST", "/admin/v1/me/password", {"currentPassword": "wrong-" + admin_temp, "newPassword": admin_pw}, atoken)
    expect(status, 401, "change password with the wrong current password", body)
    status, body = call("POST", "/admin/v1/me/password", {"currentPassword": admin_temp, "newPassword": admin_pw}, atoken)
    expect(status, 200, "change password", body)
    status, body = call("GET", f"/admin/v1/tenants/{TENANT}", token=atoken)
    expect(status, 200, "same session now works", body)
    status, _ = login(admin_name, admin_temp)
    expect(status, 401, "temporary password no longer works")
    status, body = login(admin_name, admin_pw)
    check(status == 200 and body.get("mustChangePassword") is False, "new password works, no change required", f"{status} {body}")
    atoken = body.get("accessToken", atoken)

    print("\n3. Customer admin manages viewers only, in their own customer")
    status, body = call("POST", f"/admin/v1/tenants/{TENANT}/users",
                        {"username": viewer_name, "role": "tenant_viewer", "temporaryPassword": viewer_temp}, atoken)
    expect(status, 200, "customer admin creates a viewer", body)
    viewer_id = body.get("userId") if isinstance(body, dict) else None
    status, body = call("POST", f"/admin/v1/tenants/{TENANT}/users",
                        {"username": f"e2e-boss-{sfx}@{TENANT}.test", "role": "tenant_admin", "temporaryPassword": new_password()}, atoken)
    expect(status, 403, "customer admin creates another admin", body)
    status, body = call("GET", f"/admin/v1/tenants/{TENANT}/users", token=atoken)
    names = {u["username"] for u in body} if isinstance(body, list) else set()
    check(status == 200 and {admin_name, viewer_name} <= names, "customer admin lists their users", f"{status} {names}")
    status, body = call("GET", "/admin/v1/tenants/tenant-lab/users", token=atoken)
    expect(status, 403, "customer admin lists another customer's users", body)
    status, body = call("PATCH", f"/admin/v1/tenants/{TENANT}/users/{admin_id}", {"isActive": False}, atoken)
    expect(status, 403, "customer admin disables themselves", body)

    print("\n4. Viewer signs in and can't manage users")
    status, body = login(viewer_name, viewer_temp)
    vtoken = body.get("accessToken", "")
    viewer_pw = new_password()
    status, body = call("POST", "/admin/v1/me/password", {"currentPassword": viewer_temp, "newPassword": viewer_pw}, vtoken)
    expect(status, 200, "viewer changes the temporary password", body)
    status, body = call("GET", f"/admin/v1/tenants/{TENANT}", token=vtoken)
    expect(status, 200, "viewer reads their customer", body)
    status, body = call("GET", f"/admin/v1/tenants/{TENANT}/users", token=vtoken)
    expect(status, 403, "viewer lists users", body)

    print("\n5. Disable and re-enable")
    status, body = call("PATCH", f"/admin/v1/tenants/{TENANT}/users/{viewer_id}", {"isActive": False}, atoken)
    check(status == 200 and isinstance(body, dict) and body.get("isActive") is False, "customer admin disables the viewer", f"{status} {body}")
    status, body = call("GET", f"/admin/v1/tenants/{TENANT}", token=vtoken)
    expect(status, 401, "viewer's open session stops working at once", body)
    status, _ = login(viewer_name, viewer_pw)
    expect(status, 401, "disabled viewer can't sign in")
    status, body = call("PATCH", f"/admin/v1/tenants/{TENANT}/users/{viewer_id}", {"isActive": True}, atoken)
    expect(status, 200, "customer admin re-enables the viewer", body)
    status, body = login(viewer_name, viewer_pw)
    expect(status, 200, "re-enabled viewer signs in", body)
    vtoken = body.get("accessToken", "")

    print("\n6. Forgotten password: admin resets it")
    reset_pw = new_password()
    status, body = call("POST", f"/admin/v1/tenants/{TENANT}/users/{viewer_id}/reset-password", {"temporaryPassword": reset_pw}, atoken)
    check(status == 200 and isinstance(body, dict) and body.get("mustChangePassword") is True,
          "customer admin resets the viewer's password", f"{status} {body}")
    status, body = call("GET", f"/admin/v1/tenants/{TENANT}", token=vtoken)
    check(status == 403 and isinstance(body, dict) and body.get("error") == "PASSWORD_CHANGE_REQUIRED",
          "viewer's open session can only change the password now", f"{status} {body}")
    status, _ = login(viewer_name, viewer_pw)
    expect(status, 401, "old password no longer works")
    status, body = login(viewer_name, reset_pw)
    check(status == 200 and body.get("mustChangePassword") is True, "viewer signs in with the reset password", f"{status} {body}")
    vtoken = body.get("accessToken", "")
    viewer_pw = new_password()
    status, body = call("POST", "/admin/v1/me/password", {"currentPassword": reset_pw, "newPassword": viewer_pw}, vtoken)
    expect(status, 200, "viewer picks a new password", body)
    status, body = call("POST", f"/admin/v1/tenants/{TENANT}/users/{admin_id}/reset-password", {"temporaryPassword": new_password()}, atoken)
    expect(status, 403, "customer admin resets an admin's password (their own)", body)

    print("\n7. Role change (platform admin only)")
    status, body = call("PATCH", f"/admin/v1/tenants/{TENANT}/users/{viewer_id}", {"role": "tenant_admin"}, atoken)
    expect(status, 403, "customer admin promotes the viewer", body)
    status, body = call("PATCH", f"/admin/v1/tenants/{TENANT}/users/{viewer_id}", {"role": "tenant_admin"}, ptoken)
    check(status == 200 and isinstance(body, dict) and body.get("role") == "tenant_admin", "platform admin promotes the viewer", f"{status} {body}")
    status, body = call("GET", f"/admin/v1/tenants/{TENANT}", token=vtoken)
    expect(status, 401, "their session with the old role ends", body)
    status, body = login(viewer_name, viewer_pw)
    check(status == 200 and body.get("role") == "tenant_admin", "they sign in again as customer admin", f"{status} {body}")
    status, body = call("GET", f"/admin/v1/tenants/{TENANT}/users", token=body.get("accessToken", ""))
    expect(status, 200, "and can now list users", body)

    print("\n8. Clean up: disable both test users")
    for uid, name in ((viewer_id, viewer_name), (admin_id, admin_name)):
        status, body = call("PATCH", f"/admin/v1/tenants/{TENANT}/users/{uid}", {"isActive": False}, ptoken)
        expect(status, 200, f"disable {name}", body)

    failed = [what for ok, what in results if not ok]
    print(f"\n{len(results) - len(failed)} of {len(results)} checks passed.")
    if failed:
        print("Failed:\n  - " + "\n  - ".join(failed))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
