"""Domain errors mapped to the HTTP status codes required by TDD §9.3."""

from __future__ import annotations

import logging
import uuid

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


_log = logging.getLogger(__name__)


class UnauthorizedError(Exception):
    """Missing or unrecognized bearer token."""


class ForbiddenError(Exception):
    """Authenticated, but the claimed identity does not match the token binding."""


class PasswordChangeRequiredError(Exception):
    """Signed in with a temporary password: only changing the password is allowed."""


class ConflictError(Exception):
    """Unknown job, stale/invalid receipt token, or gateway/job binding mismatch."""


class BadRequestError(Exception):
    """Client contract defect distinct from pydantic validation, e.g. a missing
    required field that isn't part of the declared request model."""


class NotFoundError(Exception):
    """Referenced resource does not exist."""


class NotConfiguredError(Exception):
    """A feature this deployment hasn't been set up for (503)."""


class UpstreamError(Exception):
    """A service this API depends on refused or failed (502)."""


class TooManyRequestsError(Exception):
    """A per-customer rate limit was hit (429)."""


def install_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(RequestValidationError)
    async def _on_validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        # TDD §9.3 has no 422 entry; a malformed request is a "client contract defect" -> 400.
        # Only type/loc/msg: "ctx" can hold the raw exception (not JSON-serialisable,
        # which turned validator errors into 500s) and "input" would echo request
        # data such as passwords back to the caller.
        detail = [{"type": e.get("type"), "loc": list(e.get("loc", ())), "msg": e.get("msg")} for e in exc.errors()]
        return JSONResponse(status_code=400, content={"error": "MALFORMED_REQUEST", "detail": detail})

    @app.exception_handler(BadRequestError)
    async def _on_bad_request(_: Request, exc: BadRequestError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"error": "MALFORMED_REQUEST", "detail": str(exc)})

    @app.exception_handler(UnauthorizedError)
    async def _on_unauthorized(_: Request, __: UnauthorizedError) -> JSONResponse:
        return JSONResponse(status_code=401, content={"error": "UNAUTHORIZED"})

    @app.exception_handler(ForbiddenError)
    async def _on_forbidden(_: Request, exc: ForbiddenError) -> JSONResponse:
        # A reason only where the router gives one (e.g. "not in your plan").
        content = {"error": "FORBIDDEN", **({"detail": str(exc)} if str(exc) else {})}
        return JSONResponse(status_code=403, content=content)

    @app.exception_handler(PasswordChangeRequiredError)
    async def _on_password_change_required(_: Request, __: PasswordChangeRequiredError) -> JSONResponse:
        return JSONResponse(status_code=403, content={"error": "PASSWORD_CHANGE_REQUIRED"})

    @app.exception_handler(ConflictError)
    async def _on_conflict(_: Request, exc: ConflictError) -> JSONResponse:
        return JSONResponse(status_code=409, content={"error": "CONFLICT", "detail": str(exc)})

    @app.exception_handler(NotConfiguredError)
    async def _not_configured(request: Request, exc: NotConfiguredError) -> JSONResponse:
        return JSONResponse(status_code=503, content={"error": "NOT_CONFIGURED", "detail": str(exc)})

    @app.exception_handler(UpstreamError)
    async def _upstream(request: Request, exc: UpstreamError) -> JSONResponse:
        return JSONResponse(status_code=502, content={"error": "UPSTREAM_FAILED", "detail": str(exc)})

    @app.exception_handler(TooManyRequestsError)
    async def _too_many(_: Request, exc: TooManyRequestsError) -> JSONResponse:
        return JSONResponse(status_code=429, content={"error": "TOO_MANY_REQUESTS", "detail": str(exc)}, headers={"Retry-After": "60"})

    @app.exception_handler(NotFoundError)
    async def _on_not_found(_: Request, exc: NotFoundError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"error": "NOT_FOUND", "detail": str(exc)})

    @app.exception_handler(Exception)
    async def _on_unhandled(request: Request, exc: Exception) -> JSONResponse:
        # The exception text can hold database details (constraint names,
        # key values) or an upstream service's reply: it goes to the server
        # log under a reference, and the caller gets only the reference.
        reference = uuid.uuid4().hex[:12]
        _log.error("unhandled error %s on %s %s", reference, request.method, request.url.path, exc_info=exc)
        return JSONResponse(
            status_code=500,
            content={"error": "INTERNAL_ERROR", "detail": f"Something went wrong on our side (reference {reference}).",
                     "reference": reference},
        )
