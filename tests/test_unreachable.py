from datetime import datetime, timedelta

import pytest

from tests.conftest import create_device, deploy, managed_device, settle
from tests.fakes.certs import fingerprint, self_signed


async def probe(client, device_id):
    return (await client.post(f"/api/devices/{device_id}/probe")).json()


async def test_unreachable_after_three_failed_probes_then_recovery(client, app, tls_device, webhooks):
    device, _ = await managed_device(client, tls_device)
    await deploy(client, device["id"])
    await tls_device.stop()

    assert (await probe(client, device["id"]))["state"] == "IN_SYNC"
    assert (await probe(client, device["id"]))["state"] == "IN_SYNC"
    third = await probe(client, device["id"])
    assert third["state"] == "UNREACHABLE"
    assert third["consecutive_probe_failures"] == 3
    await settle(app)
    [down] = webhooks.of_type("device_unreachable")
    assert down["device"]["id"] == device["id"]
    assert down["level"] == "error"

    assert (await probe(client, device["id"]))["state"] == "UNREACHABLE"
    await settle(app)
    assert len(webhooks.of_type("device_unreachable")) == 1

    await tls_device.start()
    recovered = await probe(client, device["id"])
    assert recovered["state"] == "IN_SYNC"
    assert recovered["consecutive_probe_failures"] == 0
    await settle(app)
    assert len(webhooks.of_type("device_recovered")) == 1
    assert {e["event"] for e in (await client.get("/api/events")).json()} == {"device_unreachable", "device_recovered"}


async def test_device_returning_with_a_factory_cert_is_drift(client, app, clock, tls_device, webhooks):
    device, cert = await managed_device(client, tls_device)
    await deploy(client, device["id"])
    await tls_device.stop()
    for _ in range(3):
        await probe(client, device["id"])
    tls_device.present(*self_signed("factory-reset", clock.now()))
    await tls_device.start()

    assert (await probe(client, device["id"]))["state"] == "DRIFT_DETECTED"
    await settle(app)
    assert [e["event"] for e in webhooks.events] == ["device_unreachable", "device_recovered", "drift_detected"]
    assert fingerprint(tls_device.cert_pem) == cert["fingerprint_sha256"]


async def test_monitor_only_device_can_be_unreachable(client, app, tls_device, webhooks):
    device = await create_device(client, tls_device)
    await tls_device.stop()
    for _ in range(3):
        result = await probe(client, device["id"])
    assert result["state"] == "UNREACHABLE"
    await tls_device.start()
    assert (await probe(client, device["id"]))["state"] == "MONITOR_ONLY"
    await settle(app)
    assert [e["event"] for e in webhooks.events] == ["device_unreachable", "device_recovered"]


async def make_unreachable(client, tls_device) -> dict:
    device = await create_device(client, tls_device)
    await tls_device.stop()
    for _ in range(3):
        result = await probe(client, device["id"])
    assert result["state"] == "UNREACHABLE"
    return device


async def test_passing_connection_test_recovers_an_unreachable_device(client, app, tls_device, webhooks):
    device = await make_unreachable(client, tls_device)
    await tls_device.start()

    tested = (await client.post(f"/api/devices/{device['id']}/test-connection")).json()
    assert tested["success"] is True
    after = (await client.get(f"/api/devices/{device['id']}")).json()
    assert after["state"] == "MONITOR_ONLY"
    assert after["consecutive_probe_failures"] == 0
    await settle(app)
    assert [e["event"] for e in webhooks.events] == ["device_unreachable", "device_recovered"]


async def test_failed_connection_test_counts_as_a_failed_probe(client, tls_device):
    device = await create_device(client, tls_device)
    await tls_device.stop()
    assert (await client.post(f"/api/devices/{device['id']}/test-connection")).json()["success"] is False
    assert (await client.get(f"/api/devices/{device['id']}")).json()["consecutive_probe_failures"] == 1


async def minutes_to_next_sweep(client) -> float:
    summary = (await client.get("/api/dashboard/summary")).json()
    due = datetime.fromisoformat(summary["next_sweep_at"]) - datetime.fromisoformat(summary["server_time"])
    return due / timedelta(minutes=1)


async def test_unreachable_device_is_retried_every_15_minutes(client, scheduler, tls_device):
    device = await make_unreachable(client, tls_device)
    assert await minutes_to_next_sweep(client) == 15

    await scheduler.advance(timedelta(minutes=16))
    still_down = (await client.get(f"/api/devices/{device['id']}")).json()
    assert still_down["consecutive_probe_failures"] == 4
    assert still_down["state"] == "UNREACHABLE"

    await tls_device.start()
    await scheduler.advance(timedelta(minutes=15))
    assert (await client.get(f"/api/devices/{device['id']}")).json()["state"] == "MONITOR_ONLY"
    # Once reachable it goes back to its own polling interval.
    assert await minutes_to_next_sweep(client) == pytest.approx(360, abs=1)


async def test_retry_never_waits_longer_than_the_devices_own_interval(client, tls_device):
    await make_unreachable(client, tls_device)
    device = (await client.get("/api/devices")).json()[0]
    await client.patch(f"/api/devices/{device['id']}", json={"polling_interval_minutes": 5})
    assert await minutes_to_next_sweep(client) == 5
