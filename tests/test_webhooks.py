import json
import time

from tests.conftest import CF_TOKEN, DEVICE_PASSWORD, create_device, issue_certificate
from tests.fakes.webhook_receiver import WebhookReceiver


async def test_create_list_delete(client):
    created = await client.post("/api/webhooks", json={"url": "https://hooks.example.com/certfabric"})
    assert created.status_code == 201
    assert [h["url"] for h in (await client.get("/api/webhooks")).json()] == ["https://hooks.example.com/certfabric"]
    assert (await client.delete(f"/api/webhooks/{created.json()['id']}")).status_code == 204
    assert (await client.get("/api/webhooks")).json() == []


async def test_rejects_non_http_urls(client):
    for url in ["ftp://x.example.com", "file:///etc/passwd", "not a url"]:
        assert (await client.post("/api/webhooks", json={"url": url})).status_code == 422


async def test_event_is_delivered_to_every_webhook(client, app, webhooks):
    second = await WebhookReceiver().start()
    await client.post("/api/webhooks", json={"url": second.url})
    assert (await client.post("/api/webhooks/test")).status_code == 202
    await app.state.notifier.drain()
    await second.stop()
    for receiver in (webhooks, second):
        [event] = receiver.events
        assert event["event"] == "test"
        assert event["message"]
        assert event["timestamp"]


async def test_payload_carries_no_secrets(client, app, webhooks, tls_device):
    from certfabric.models import Certificate, Device

    cert = await issue_certificate(client, ["printer.lan.example.com"])
    device = await create_device(client, tls_device, sni="printer.lan.example.com", certificate_id=cert["id"])
    async with app.state.db.session() as db:
        device_row = await db.get(Device, device["id"])
        cert_row = await db.get(Certificate, cert["id"])
    await app.state.notifier.emit("drift_detected", "Drift", device=device_row, certificate=cert_row)
    await app.state.notifier.drain()
    raw = json.dumps(webhooks.events)
    assert webhooks.events[0]["device"]["id"] == device["id"]
    assert webhooks.events[0]["certificate"]["fingerprint_sha256"] == cert["fingerprint_sha256"]
    for secret in [DEVICE_PASSWORD, CF_TOKEN, "PRIVATE KEY", "encrypted"]:
        assert secret not in raw


async def test_failing_or_slow_receiver_does_not_block_the_sender(client, app):
    broken = await WebhookReceiver(status=500).start()
    slow = await WebhookReceiver(delay=2).start()
    await client.post("/api/webhooks", json={"url": broken.url})
    await client.post("/api/webhooks", json={"url": slow.url})
    await client.post("/api/webhooks", json={"url": "http://127.0.0.1:1/unreachable"})
    started = time.monotonic()
    assert (await client.post("/api/webhooks/test")).status_code == 202
    assert time.monotonic() - started < 1
    await app.state.notifier.drain()
    assert len(broken.events) == 1 and len(slow.events) == 1
    await broken.stop()
    await slow.stop()


async def test_slack_webhook_gets_a_message_and_its_url_is_never_shown(client, app, settings):
    import sqlite3

    slack = await WebhookReceiver().start()
    secret_url = f"{slack.url}/T000/B000/XXXXsecretXXXXabcd"
    created = await client.post("/api/webhooks", json={"url": secret_url, "kind": "slack"})
    assert created.status_code == 201
    [listed] = (await client.get("/api/webhooks")).json()
    assert listed["kind"] == "slack"
    assert "secret" not in listed["url"] and listed["url"].endswith("abcd")
    stored = sqlite3.connect(settings.db_path).execute("SELECT url, encrypted_url FROM webhooks").fetchall()
    assert stored[0][0] is None and "secret" not in stored[0][1]

    assert (await client.post("/api/webhooks/test")).status_code == 202
    await app.state.notifier.drain()
    await slack.stop()
    [message] = slack.events
    assert set(message) == {"text"}
    assert "*Test*" in message["text"]


async def test_slack_message_names_the_device_and_certificate_and_escapes_text(client, app, tls_device):
    from certfabric.models import Certificate, Device
    from certfabric.notifier import slack_message

    slack = await WebhookReceiver().start()
    await client.post("/api/webhooks", json={"url": slack.url, "kind": "slack"})
    cert = await issue_certificate(client, ["printer.lan.example.com"])
    device = await create_device(client, tls_device, sni="printer.lan.example.com", certificate_id=cert["id"])
    async with app.state.db.session() as db:
        device_row = await db.get(Device, device["id"])
        cert_row = await db.get(Certificate, cert["id"])
    await app.state.notifier.emit("drift_detected", "Serving <other> & more", device=device_row, certificate=cert_row, level="error")
    await app.state.notifier.drain()
    await slack.stop()
    [message] = slack.events
    text = message["text"]
    assert text.startswith(":rotating_light: *Drift detected*: Serving &lt;other&gt; &amp; more")
    assert device["name"] in text and "printer.lan.example.com" in text
    for secret in [DEVICE_PASSWORD, CF_TOKEN, "PRIVATE KEY"]:
        assert secret not in json.dumps(message)
    assert slack_message({"event": "test", "level": "info", "message": "x", "device": None, "certificate": None}) == {
        "text": ":information_source: *Test*: x"
    }


async def test_failed_slack_delivery_does_not_log_the_url(client, app, caplog):
    broken = await WebhookReceiver(status=404).start()
    secret_url = f"{broken.url}/T000/B000/XXXXsecretXXXX"
    await client.post("/api/webhooks", json={"url": secret_url, "kind": "slack"})
    await client.post("/api/webhooks/test")
    await app.state.notifier.drain()
    await broken.stop()
    assert "Slack webhook delivery of test failed: HTTP 404" in caplog.text
    assert "secret" not in caplog.text


async def test_rejects_unknown_kind(client):
    assert (await client.post("/api/webhooks", json={"url": "https://x.example.com", "kind": "teams"})).status_code == 422
