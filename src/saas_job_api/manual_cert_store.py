"""Storage for manual certificates (migration 027)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import replace

import asyncpg
from asyncpg import Pool

from .manual_certs import ManualCertificate


class DuplicateFingerprintError(Exception):
    def __init__(self, fingerprints: list[str]) -> None:
        super().__init__(", ".join(fingerprints))
        self.fingerprints = fingerprints


def parents_first(certs: list[ManualCertificate]) -> list[ManualCertificate]:
    """Issuers before the certificates they issued (for the chain link's foreign key)."""
    by_id = {c.certificate_id: c for c in certs}

    def depth(cert: ManualCertificate) -> int:
        seen: set[str] = set()
        n = 0
        while cert.chain_parent_id in by_id and cert.certificate_id not in seen:
            seen.add(cert.certificate_id)
            cert = by_id[cert.chain_parent_id]
            n += 1
        return n

    return sorted(certs, key=depth)


class ManualCertificateStoreBase(ABC):
    @abstractmethod
    async def list_by_tenant(self, tenant_id: str, *, include_archived: bool = False) -> list[ManualCertificate]: ...

    @abstractmethod
    async def get(self, tenant_id: str, certificate_id: str) -> ManualCertificate | None: ...

    @abstractmethod
    async def create_many(self, certs: list[ManualCertificate]) -> list[ManualCertificate]:
        """All or nothing. Raises DuplicateFingerprintError if a fingerprint
        is already stored for the customer (archived ones included)."""

    @abstractmethod
    async def update(self, cert: ManualCertificate) -> ManualCertificate:
        """Saves display_name, owner, notes, archived_at and updated_at."""

    @abstractmethod
    async def delete(self, tenant_id: str, certificate_id: str) -> bool: ...


class MemoryManualCertificateStore(ManualCertificateStoreBase):
    def __init__(self) -> None:
        self._rows: dict[str, ManualCertificate] = {}

    async def list_by_tenant(self, tenant_id: str, *, include_archived: bool = False) -> list[ManualCertificate]:
        return sorted(
            (c for c in self._rows.values() if c.tenant_id == tenant_id and (include_archived or c.archived_at is None)),
            key=lambda c: (c.valid_to, c.display_name),
        )

    async def get(self, tenant_id: str, certificate_id: str) -> ManualCertificate | None:
        cert = self._rows.get(certificate_id)
        return cert if cert is not None and cert.tenant_id == tenant_id else None

    async def create_many(self, certs: list[ManualCertificate]) -> list[ManualCertificate]:
        taken = {(c.tenant_id, c.fingerprint) for c in self._rows.values() if c.fingerprint}
        clash = [c.fingerprint for c in certs if c.fingerprint and (c.tenant_id, c.fingerprint) in taken]
        if clash:
            raise DuplicateFingerprintError(clash)
        for cert in certs:
            self._rows[cert.certificate_id] = cert
        return certs

    async def update(self, cert: ManualCertificate) -> ManualCertificate:
        current = self._rows[cert.certificate_id]
        saved = replace(
            current, display_name=cert.display_name, owner=cert.owner, notes=cert.notes,
            archived_at=cert.archived_at, updated_at=cert.updated_at,
        )
        self._rows[cert.certificate_id] = saved
        return saved

    async def delete(self, tenant_id: str, certificate_id: str) -> bool:
        cert = await self.get(tenant_id, certificate_id)
        if cert is None:
            return False
        del self._rows[certificate_id]
        for other in list(self._rows.values()):
            if other.chain_parent_id == certificate_id:
                self._rows[other.certificate_id] = replace(other, chain_parent_id=None)
        return True


_COLUMNS = (
    "certificate_id, tenant_id, display_name, method, subject, issuer, serial_number, valid_from, valid_to, "
    "fingerprint, san, key_type, key_size, is_ca, chain_parent_id, owner, notes, archived_at, created_by, "
    "created_by_name, created_at, updated_at"
)


class PostgresManualCertificateStore(ManualCertificateStoreBase):
    def __init__(self, pool: Pool) -> None:
        self.pool = pool

    async def list_by_tenant(self, tenant_id: str, *, include_archived: bool = False) -> list[ManualCertificate]:
        where = "tenant_id = $1" + ("" if include_archived else " AND archived_at IS NULL")
        async with self.pool.acquire() as conn:
            rows = await conn.fetch(f"SELECT {_COLUMNS} FROM manual_certificates WHERE {where} ORDER BY valid_to, display_name", tenant_id)
        return [self._row(r) for r in rows]

    async def get(self, tenant_id: str, certificate_id: str) -> ManualCertificate | None:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT {_COLUMNS} FROM manual_certificates WHERE tenant_id = $1 AND certificate_id = $2",
                tenant_id, certificate_id,
            )
        return self._row(row) if row is not None else None

    async def create_many(self, certs: list[ManualCertificate]) -> list[ManualCertificate]:
        if not certs:
            return []
        tenant_id = certs[0].tenant_id
        prints = [c.fingerprint for c in certs if c.fingerprint]
        async with self.pool.acquire() as conn:
            async with conn.transaction():
                if prints:
                    clash = await conn.fetch(
                        "SELECT fingerprint FROM manual_certificates WHERE tenant_id = $1 AND fingerprint = ANY($2::text[])",
                        tenant_id, prints,
                    )
                    if clash:
                        raise DuplicateFingerprintError([r["fingerprint"] for r in clash])
                # Parents first, so the chain link's foreign key is satisfied.
                ordered = parents_first(certs)
                try:
                    for c in ordered:
                        await conn.execute(
                            f"INSERT INTO manual_certificates ({_COLUMNS}) VALUES "
                            "($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)",
                            c.certificate_id, c.tenant_id, c.display_name, c.method, c.subject, c.issuer, c.serial_number,
                            c.valid_from, c.valid_to, c.fingerprint, list(c.san), c.key_type, c.key_size, c.is_ca,
                            c.chain_parent_id, c.owner, c.notes, c.archived_at, c.created_by, c.created_by_name,
                            c.created_at, c.updated_at,
                        )
                except asyncpg.UniqueViolationError:
                    # Lost a race with a concurrent add of the same certificate.
                    raise DuplicateFingerprintError(prints) from None
        return certs

    async def update(self, cert: ManualCertificate) -> ManualCertificate:
        async with self.pool.acquire() as conn:
            row = await conn.fetchrow(
                "UPDATE manual_certificates SET display_name = $3, owner = $4, notes = $5, archived_at = $6, updated_at = $7 "
                f"WHERE tenant_id = $1 AND certificate_id = $2 RETURNING {_COLUMNS}",
                cert.tenant_id, cert.certificate_id, cert.display_name, cert.owner, cert.notes, cert.archived_at, cert.updated_at,
            )
        return self._row(row)

    async def delete(self, tenant_id: str, certificate_id: str) -> bool:
        async with self.pool.acquire() as conn:
            result = await conn.execute(
                "DELETE FROM manual_certificates WHERE tenant_id = $1 AND certificate_id = $2", tenant_id, certificate_id,
            )
        return result.endswith(" 1")

    @staticmethod
    def _row(row) -> ManualCertificate:
        return ManualCertificate(
            certificate_id=row["certificate_id"], tenant_id=row["tenant_id"], display_name=row["display_name"],
            method=row["method"], subject=row["subject"], issuer=row["issuer"], serial_number=row["serial_number"],
            valid_from=row["valid_from"], valid_to=row["valid_to"], fingerprint=row["fingerprint"],
            san=tuple(row["san"] or ()), key_type=row["key_type"], key_size=row["key_size"], is_ca=row["is_ca"],
            chain_parent_id=row["chain_parent_id"], owner=row["owner"], notes=row["notes"],
            archived_at=row["archived_at"], created_by=row["created_by"], created_by_name=row["created_by_name"],
            created_at=row["created_at"], updated_at=row["updated_at"],
        )
