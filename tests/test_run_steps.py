"""The gateway's run log: steps sent with a result or failure report, kept
with the job and shown in the customer's scan history."""

from __future__ import annotations

from saas_job_api.identity import AdminRole

from conftest import TEST_TENANT_ID
from test_certificates import login
from test_results import CERT, _seed_claim_and_ack

HISTORY = f"/admin/v1/tenants/{TEST_TENANT_ID}/jobs"
DIGEST = "sha256:" + "a" * 64

STEPS = [
    {"at": "2026-08-02T01:30:00Z", "step": "received", "attempt": 1},
    {"at": "2026-08-02T01:30:01Z", "step": "target_checked"},
    {"at": "2026-08-02T01:30:02Z", "step": "plugin_verified", "plugin": "tls-scanner", "version": "2.1",
     "imageDigest": DIGEST, "trust": "tuf"},
    {"at": "2026-08-02T01:30:03Z", "step": "sandbox_started", "plugin": "tls-scanner", "version": "2.1"},
    {"at": "2026-08-02T01:30:05Z", "step": "plugin_finished", "durationMs": 1800, "records": 1},
    {"at": "2026-08-02T01:30:05Z", "step": "sandbox_removed"},
]


async def _history_row(app, client, job_id: str) -> dict:
    viewer = await login(app, client, "viewer", AdminRole.TENANT_VIEWER, TEST_TENANT_ID)
    items = (await client.get(HISTORY, headers=viewer)).json()
    return next(i for i in items if i["jobId"] == job_id)


async def test_result_steps_are_kept_and_shown_to_the_customer(app, client, admin_headers, gateway_headers) -> None:
    job_id = await _seed_claim_and_ack(client, admin_headers, gateway_headers)
    resp = await client.post(
        f"/gateway/v1/jobs/{job_id}/results",
        json={"attemptToken": "attempt-1", "pluginId": "tls-scanner", "pluginVersion": "2.1",
              "certificates": [CERT], "runSteps": STEPS},
        headers=gateway_headers,
    )
    assert resp.status_code == 200, resp.text

    row = await _history_row(app, client, job_id)
    assert [s["step"] for s in row["runSteps"]] == [s["step"] for s in STEPS]
    assert row["runSteps"][2] == {**STEPS[2], "at": "2026-08-02T01:30:02Z"}
    # Empty fields are left out.
    assert row["runSteps"][1] == {"at": "2026-08-02T01:30:01Z", "step": "target_checked"}


async def test_failure_steps_are_kept(app, client, admin_headers, gateway_headers) -> None:
    job_id = await _seed_claim_and_ack(client, admin_headers, gateway_headers)
    steps = [
        {"at": "2026-08-02T01:30:00Z", "step": "received", "attempt": 1},
        {"at": "2026-08-02T01:30:04Z", "step": "plugin_failed", "errorCode": "PluginReportedFailureError",
         "pluginErrorCode": "ACCESS_DENIED"},
        {"at": "2026-08-02T01:30:04Z", "step": "gave_up", "errorCode": "DISPATCH_CONTRACT_ERROR"},
    ]
    resp = await client.post(
        f"/gateway/v1/jobs/{job_id}/failed",
        json={"attemptToken": "attempt-1", "errorCode": "DISPATCH_CONTRACT_ERROR",
              "reason": "PluginReportedFailureError", "pluginErrorCode": "ACCESS_DENIED", "runSteps": steps},
        headers=gateway_headers,
    )
    assert resp.status_code == 200, resp.text

    row = await _history_row(app, client, job_id)
    assert row["state"] == "FAILED"
    assert row["runSteps"] == steps


async def test_older_gateways_send_no_steps(app, client, admin_headers, gateway_headers) -> None:
    job_id = await _seed_claim_and_ack(client, admin_headers, gateway_headers)
    await client.post(
        f"/gateway/v1/jobs/{job_id}/results",
        json={"attemptToken": "attempt-1", "pluginId": "tls-scanner", "pluginVersion": "2.1", "certificates": [CERT]},
        headers=gateway_headers,
    )
    assert (await _history_row(app, client, job_id))["runSteps"] is None


async def test_a_retried_submission_keeps_the_first_steps(app, client, admin_headers, gateway_headers) -> None:
    job_id = await _seed_claim_and_ack(client, admin_headers, gateway_headers)
    body = {"attemptToken": "attempt-1", "pluginId": "tls-scanner", "pluginVersion": "2.1", "certificates": [CERT]}
    await client.post(f"/gateway/v1/jobs/{job_id}/results", json={**body, "runSteps": STEPS}, headers=gateway_headers)
    again = await client.post(
        f"/gateway/v1/jobs/{job_id}/results", json={**body, "runSteps": STEPS[:1]}, headers=gateway_headers,
    )
    assert again.status_code == 200
    assert len((await _history_row(app, client, job_id))["runSteps"]) == len(STEPS)


async def test_free_text_and_unknown_steps_are_refused(client, admin_headers, gateway_headers) -> None:
    job_id = await _seed_claim_and_ack(client, admin_headers, gateway_headers)
    base = {"attemptToken": "attempt-1", "pluginId": "tls-scanner", "pluginVersion": "2.1", "certificates": [CERT]}
    bad = [
        [{"at": "2026-08-02T01:30:00Z", "step": "received", "message": "connecting to db01.corp"}],  # extra field
        [{"at": "2026-08-02T01:30:00Z", "step": "something_else"}],  # not a known step
        [{"at": "2026-08-02T01:30:00Z", "step": "plugin_failed", "errorCode": "Access denied for db01"}],  # text
        [{"at": "2026-08-02T01:30:00Z", "step": "received"}] * 51,  # too many
    ]
    for steps in bad:
        resp = await client.post(
            f"/gateway/v1/jobs/{job_id}/results", json={**base, "runSteps": steps}, headers=gateway_headers,
        )
        assert resp.status_code in (400, 422), steps
