"""Events: recorded for the dashboard and posted to every webhook.

A generic webhook receives the event as JSON; a Slack webhook receives a message made from it.
Payloads are built from an allow-list of fields and never carry secrets. A Slack webhook's URL
is itself a secret, so it is never logged.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Any, Literal

import httpx
from sqlalchemy import select
from starlette.datastructures import State

from certfabric.models import AuditEvent, Certificate, Device, Webhook

log = logging.getLogger(__name__)

EventType = Literal[
    "drift_detected",
    "device_unreachable",
    "device_recovered",
    "deploy_failed",
    "renewal_failed",
    "test",
]
Level = Literal["info", "warning", "error"]
DELIVERY_TIMEOUT_SECONDS = 10.0

EVENT_TITLES: dict[str, str] = {
    "drift_detected": "Drift detected",
    "device_unreachable": "Device unreachable",
    "device_recovered": "Device recovered",
    "deploy_failed": "Deploy failed",
    "renewal_failed": "Renewal failed",
    "test": "Test",
}
LEVEL_EMOJI: dict[str, str] = {"info": ":information_source:", "warning": ":warning:", "error": ":rotating_light:"}


def device_summary(device: Device) -> dict[str, Any]:
    return {
        "id": device.id,
        "name": device.name,
        "hostname": device.hostname,
        "port": device.port,
        "plugin_id": device.plugin_id,
        "presented_fingerprint": device.presented_fingerprint,
    }


def certificate_summary(cert: Certificate) -> dict[str, Any]:
    return {
        "id": cert.id,
        "domain_primary": cert.domain_primary,
        "sans": cert.san_list,
        "fingerprint_sha256": cert.fingerprint_sha256,
        "expires_at": cert.expires_at.isoformat(),
    }


def _slack_escape(text: str) -> str:
    """Slack treats &, < and > as control characters in message text."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack_message(payload: dict[str, Any]) -> dict[str, Any]:
    """A Slack incoming-webhook body for an event payload, using only what the payload holds."""
    title = EVENT_TITLES.get(payload["event"], payload["event"])
    lines = [f"{LEVEL_EMOJI[payload['level']]} *{title}*: {_slack_escape(payload['message'])}"]
    if device := payload["device"]:
        lines.append(f"*Device:* {_slack_escape(device['name'])} ({_slack_escape(device['hostname'])}:{device['port']})")
    if cert := payload["certificate"]:
        lines.append(
            f"*Certificate:* {_slack_escape(cert['domain_primary'])}, expires {cert['expires_at'][:10]}"
        )
    return {"text": "\n".join(lines)}


class Notifier:
    def __init__(self, state: State) -> None:
        self._state = state
        self._tasks: set[asyncio.Task[None]] = set()

    async def emit(
        self,
        event: EventType,
        message: str,
        *,
        device: Device | None = None,
        certificate: Certificate | None = None,
        level: Level = "info",
    ) -> None:
        """Record the event and queue its delivery to every webhook. Never waits for receivers."""
        now = self._state.clock.now()
        payload: dict[str, Any] = {
            "event": event,
            "level": level,
            "timestamp": now.isoformat(),
            "message": message,
            "device": device_summary(device) if device else None,
            "certificate": certificate_summary(certificate) if certificate else None,
        }
        async with self._state.db.session() as db, db.begin():
            if event != "test":
                db.add(
                    AuditEvent(
                        id=uuid.uuid4().hex,
                        timestamp=now,
                        level=level,
                        event=event,
                        message=message,
                        device_id=device.id if device else None,
                        cert_id=certificate.id if certificate else None,
                    )
                )
            hooks = list(await db.scalars(select(Webhook)))
        vault = self._state.vault
        for hook in hooks:
            if hook.kind == "slack":
                assert hook.encrypted_url is not None
                delivery = self._deliver(vault.decrypt(hook.encrypted_url), slack_message(payload), event, None)
            else:
                assert hook.url is not None
                delivery = self._deliver(hook.url, payload, event, hook.url)
            task = asyncio.create_task(delivery)
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def _deliver(self, url: str, body: dict[str, Any], event: str, loggable_url: str | None) -> None:
        """Post one delivery. With no loggable_url the URL is secret, so neither it nor the error text is logged."""
        try:
            async with httpx.AsyncClient(timeout=DELIVERY_TIMEOUT_SECONDS) as client:
                response = await client.post(url, json=body)
                response.raise_for_status()
        except Exception as exc:
            if loggable_url is not None:
                log.warning("Webhook delivery of %s to %s failed: %s", event, loggable_url, exc)
            else:
                # httpx puts the URL in its error messages, so report only the kind of failure.
                reason = (
                    f"HTTP {exc.response.status_code}" if isinstance(exc, httpx.HTTPStatusError) else type(exc).__name__
                )
                log.warning("Slack webhook delivery of %s failed: %s", event, reason)

    async def drain(self) -> None:
        """Wait for deliveries in flight (used at shutdown and by tests)."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
