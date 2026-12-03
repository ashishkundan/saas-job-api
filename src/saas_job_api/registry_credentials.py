"""Per-customer plugin-registry pull logins for gateway enrolment (step 8b).

Each customer gets one read-only ACR token, gw-<customer>, on the plugin
repositories' scope map (the same token issue-enrolment.sh makes). Every
enrolment generates a fresh 90-day password in the slot the running gateway
is NOT using (the missing one, else the one that expires first), so a
gateway keeps pulling plugins until it re-enrols with the new file.

AzureAcrTokenIssuer talks to Azure Resource Manager with the API's managed
identity (Container Apps IDENTITY_ENDPOINT). That identity needs, on the
registry: tokens read/write, generateCredentials and scopeMaps read.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone

ARM = "https://management.azure.com"
ACR_API_VERSION = "2023-07-01"


class RegistryCredentialError(Exception):
    """The registry login couldn't be issued (Azure refused or is unreachable)."""


@dataclass(frozen=True)
class RegistryCredential:
    username: str
    password: str
    # Date to show the customer; a day before the real expiry, as the script does.
    expires: date


def registry_token_name(tenant_id: str) -> str:
    """gw-<customer>, the same name issue-enrolment.sh uses."""
    cleaned = re.sub(r"[^a-z0-9-]", "", tenant_id.lower().replace("_", "-").replace(".", "-"))
    return "gw-" + cleaned[:45]


def pick_password_slot(passwords: list[dict]) -> str:
    """The slot the running gateway isn't using: an empty one, else the one that expires first."""
    have = {p.get("name"): p.get("expiry") or "" for p in passwords if p.get("name")}
    for name in ("password1", "password2"):
        if name not in have:
            return name
    return min(have, key=have.get)


class RegistryCredentialIssuer(ABC):
    @abstractmethod
    async def issue(self, tenant_id: str) -> RegistryCredential:
        """Create the customer's token if needed and return a fresh password."""


class AzureAcrTokenIssuer(RegistryCredentialIssuer):
    def __init__(self, *, registry_id: str, scope_map: str, client_id: str | None, valid_days: int = 90) -> None:
        self.registry_id = registry_id.rstrip("/")
        self.scope_map_id = f"{self.registry_id}/scopeMaps/{scope_map}"
        self.client_id = client_id
        self.valid_days = valid_days

    async def issue(self, tenant_id: str) -> RegistryCredential:
        return await asyncio.to_thread(self._issue, tenant_id)

    # -- blocking helpers (run in a worker thread) --

    def _access_token(self) -> str:
        endpoint, header = os.environ.get("IDENTITY_ENDPOINT"), os.environ.get("IDENTITY_HEADER")
        if not endpoint or not header:
            raise RegistryCredentialError("no managed identity available to the API")
        query = {"resource": ARM + "/", "api-version": "2019-08-01"}
        if self.client_id:
            query["client_id"] = self.client_id
        req = urllib.request.Request(f"{endpoint}?{urllib.parse.urlencode(query)}", headers={"X-IDENTITY-HEADER": header})
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read())["access_token"]
        except (urllib.error.URLError, KeyError, ValueError) as exc:
            raise RegistryCredentialError(f"managed identity token failed: {exc}") from None

    def _call(self, method: str, url: str, token: str, body: dict | None = None) -> tuple[int, dict, dict]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {token}")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else {}), dict(resp.headers)
        except urllib.error.HTTPError as err:
            raw = err.read()
            try:
                payload = json.loads(raw) if raw else {}
            except ValueError:
                payload = {}
            return err.code, payload, dict(err.headers)
        except urllib.error.URLError as exc:
            raise RegistryCredentialError(f"Azure unreachable: {exc}") from None

    def _wait(self, url: str, token: str, done) -> dict:
        for _ in range(30):
            status, body, _ = self._call("GET", url, token)
            if status >= 400:
                raise RegistryCredentialError(f"Azure returned {status}: {_message(body)}")
            if done(body):
                return body
            time.sleep(2)
        raise RegistryCredentialError("Azure operation timed out")

    def _issue(self, tenant_id: str) -> RegistryCredential:
        token = self._access_token()
        name = registry_token_name(tenant_id)
        token_url = f"{ARM}{self.registry_id}/tokens/{name}?api-version={ACR_API_VERSION}"

        status, body, _ = self._call("GET", token_url, token)
        if status == 404:
            status, body, _ = self._call(
                "PUT", token_url, token, {"properties": {"scopeMapId": self.scope_map_id, "status": "enabled"}}
            )
            if status >= 400:
                raise RegistryCredentialError(f"creating {name} failed ({status}): {_message(body)}")
            body = self._wait(token_url, token, lambda b: b.get("properties", {}).get("provisioningState") in ("Succeeded", "Failed"))
            if body["properties"]["provisioningState"] != "Succeeded":
                raise RegistryCredentialError(f"creating {name} failed")
        elif status >= 400:
            raise RegistryCredentialError(f"reading {name} failed ({status}): {_message(body)}")

        props = body.get("properties", {})
        if props.get("scopeMapId", "").lower() != self.scope_map_id.lower():
            # Never hand out a token that can do more than pull plugins.
            raise RegistryCredentialError(f"{name} is not on the plugin pull scope map; fix it by hand")
        slot = pick_password_slot((props.get("credentials") or {}).get("passwords") or [])

        expiry = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=self.valid_days)
        gen_url = f"{ARM}{self.registry_id}/generateCredentials?api-version={ACR_API_VERSION}"
        status, result, headers = self._call(
            "POST", gen_url, token,
            {"tokenId": f"{self.registry_id}/tokens/{name}", "name": slot, "expiry": expiry.strftime("%Y-%m-%dT%H:%M:%SZ")},
        )
        if status == 202:
            location = headers.get("Location") or headers.get("location")
            if not location:
                raise RegistryCredentialError("Azure accepted the request but gave no result address")
            result = self._wait(location, token, lambda b: bool(b.get("passwords")))
        elif status >= 400:
            raise RegistryCredentialError(f"new password for {name} failed ({status}): {_message(result)}")

        value = next((p.get("value") for p in result.get("passwords", []) if p.get("name") == slot), None)
        if not value:
            raise RegistryCredentialError("Azure returned no password")
        return RegistryCredential(
            username=result.get("username") or name,
            password=value,
            expires=(expiry - timedelta(days=1)).date(),
        )


def _message(body: dict) -> str:
    error = body.get("error") if isinstance(body, dict) else None
    if isinstance(error, dict):
        return f"{error.get('code', '')} {error.get('message', '')}".strip()
    return "no details"
