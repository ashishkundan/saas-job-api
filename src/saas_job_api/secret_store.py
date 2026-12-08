"""Where cloud connector secrets live: Azure Key Vault, never Postgres
(cloud and manual sources spec: security).

One secret per connector, named cc-<tenant>-<connector> (Key Vault names
allow letters, digits and dashes). Postgres keeps only that name. The API
reads and writes them with its managed identity, which needs "Key Vault
Secrets Officer" on the vault. Secret values are never logged.

MemorySecretStore is for tests and local development only.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod

VAULT_RESOURCE = "https://vault.azure.net"
API_VERSION = "7.4"
_UNSAFE = re.compile(r"[^A-Za-z0-9-]+")


class SecretStoreError(Exception):
    """The vault could not be reached or refused the call (no value in the message)."""


def connector_secret_name(tenant_id: str, connector_id: str) -> str:
    """cc-<tenant>-<connector>, Key Vault-safe and at most 127 characters."""
    clean = lambda s: _UNSAFE.sub("-", s).strip("-")  # noqa: E731
    return f"cc-{clean(tenant_id)}-{clean(connector_id)}"[:127].rstrip("-")


class SecretStoreBase(ABC):
    @abstractmethod
    async def set_secret(self, name: str, value: str) -> None: ...

    @abstractmethod
    async def get_secret(self, name: str) -> str | None:
        """None when there is no such secret."""

    @abstractmethod
    async def delete_secret(self, name: str) -> None:
        """No error when it is already gone."""


class MemorySecretStore(SecretStoreBase):
    def __init__(self) -> None:
        self._values: dict[str, str] = {}

    async def set_secret(self, name: str, value: str) -> None:
        self._values[name] = value

    async def get_secret(self, name: str) -> str | None:
        return self._values.get(name)

    async def delete_secret(self, name: str) -> None:
        self._values.pop(name, None)


class KeyVaultSecretStore(SecretStoreBase):
    """Key Vault over REST with the Container App's managed identity."""

    def __init__(self, vault_name: str, *, client_id: str | None = None) -> None:
        self.base = f"https://{vault_name}.vault.azure.net"
        self.client_id = client_id or None

    async def set_secret(self, name: str, value: str) -> None:
        await asyncio.to_thread(self._call, "PUT", name, {"value": value, "contentType": "cv360-connector"})

    async def get_secret(self, name: str) -> str | None:
        reply = await asyncio.to_thread(self._call, "GET", name, None)
        return None if reply is None else reply.get("value")

    async def delete_secret(self, name: str) -> None:
        await asyncio.to_thread(self._call, "DELETE", name, None)

    # -- blocking helpers (run in a worker thread) --

    def _token(self) -> str:
        endpoint, header = os.environ.get("IDENTITY_ENDPOINT"), os.environ.get("IDENTITY_HEADER")
        if not (endpoint and header):
            raise SecretStoreError("no managed identity available to the API")
        query = {"resource": VAULT_RESOURCE, "api-version": "2019-08-01"}
        if self.client_id:
            query["client_id"] = self.client_id
        req = urllib.request.Request(f"{endpoint}?{urllib.parse.urlencode(query)}", headers={"X-IDENTITY-HEADER": header})
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return json.loads(resp.read())["access_token"]
        except (urllib.error.URLError, KeyError, ValueError) as exc:
            raise SecretStoreError(f"managed identity token failed: {type(exc).__name__}") from None

    def _call(self, method: str, name: str, body: dict | None) -> dict | None:
        url = f"{self.base}/secrets/{urllib.parse.quote(name)}?api-version={API_VERSION}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self._token()}", "Content-Type": "application/json",
        })
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            # Never include the body: a PUT's body is the secret.
            raise SecretStoreError(f"Key Vault {method} answered {exc.code}") from None
        except (urllib.error.URLError, ValueError) as exc:
            raise SecretStoreError(f"Key Vault {method} failed: {type(exc).__name__}") from None
