"""Gateway-bound targets: checks shared by the targets and gateways routers.

A target may be tied to one of its customer's gateways, and a gateway set up
in the portal runs only the scan types chosen for it (None = all of the
customer's). Script-managed gateways (Key Vault settings) have no stored
scan types, so they run every scan type, as before.
"""

from __future__ import annotations

from .config import Settings
from .errors import BadRequestError, ConflictError, NotFoundError
from .gateway_store_base import GatewayStoreBase
from .tenancy import Target


async def check_gateway_for_target(
    gateway_store: GatewayStoreBase, settings: Settings, *, tenant_id: str, gateway_id: str, plugin_ref: str
) -> None:
    """Raise unless `gateway_id` is an active gateway of this customer that
    runs `plugin_ref`. Another customer's gateway looks the same as an
    unknown one."""
    managed = await gateway_store.get(gateway_id)
    if managed is not None and managed.tenant_id == tenant_id:
        if not managed.is_active:
            raise ConflictError(f"gateway {gateway_id} is revoked; choose another gateway")
        if managed.scan_types is not None and plugin_ref not in managed.scan_types:
            raise BadRequestError(
                f"gateway {gateway_id} doesn't run {plugin_ref}; turn that scan type on for the gateway first"
            )
        return
    if managed is None and settings.gateway_tenants.get(gateway_id) == tenant_id:
        return
    raise NotFoundError(f"gateway not found: {gateway_id}")


def targets_left_without_scanner(
    targets: list[Target], *, gateway_id: str, scan_types: tuple[str, ...] | None
) -> list[Target]:
    """Targets tied to this gateway whose scan type it would no longer run."""
    if scan_types is None:
        return []
    return [t for t in targets if t.gateway_id == gateway_id and t.plugin_ref not in scan_types]
