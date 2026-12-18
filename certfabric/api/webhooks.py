"""Webhooks that receive event notifications: generic JSON receivers and Slack incoming webhooks."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import AnyHttpUrl, BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from certfabric.api.deps import get_db
from certfabric.models import Webhook
from certfabric.secrets_display import mask
from certfabric.vault import Vault

router = APIRouter(prefix="/api/webhooks", tags=["webhooks"])

WebhookKind = Literal["generic", "slack"]


class WebhookCreate(BaseModel):
    url: AnyHttpUrl
    kind: WebhookKind = Field(
        default="generic",
        description="generic receives the event as JSON; slack posts a message to a Slack incoming webhook",
    )


class WebhookOut(BaseModel):
    id: str
    kind: WebhookKind
    url: str = Field(description="A Slack webhook's URL is a secret and is masked")
    created_at: datetime


def _masked_url(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}/{mask(parts.path.lstrip('/'))}"


def _out(hook: Webhook, vault: Vault) -> WebhookOut:
    if hook.kind == "slack":
        assert hook.encrypted_url is not None
        url = _masked_url(vault.decrypt(hook.encrypted_url))
    else:
        assert hook.url is not None
        url = hook.url
    return WebhookOut(id=hook.id, kind=hook.kind, url=url, created_at=hook.created_at)  # type: ignore[arg-type]


@router.get("")
async def list_webhooks(request: Request, db: AsyncSession = Depends(get_db)) -> list[WebhookOut]:
    vault = request.app.state.vault
    return [_out(h, vault) for h in await db.scalars(select(Webhook).order_by(Webhook.created_at))]


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_webhook(body: WebhookCreate, request: Request, db: AsyncSession = Depends(get_db)) -> WebhookOut:
    vault = request.app.state.vault
    url = str(body.url)
    hook = Webhook(id=uuid.uuid4().hex, kind=body.kind, created_at=request.app.state.clock.now())
    if body.kind == "slack":
        hook.encrypted_url = vault.encrypt(url)
    else:
        hook.url = url
    db.add(hook)
    await db.flush()
    return _out(hook, vault)


@router.delete("/{webhook_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_webhook(webhook_id: str, db: AsyncSession = Depends(get_db)) -> None:
    hook = await db.get(Webhook, webhook_id)
    if hook is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Webhook not found")
    await db.delete(hook)


@router.post("/test", status_code=status.HTTP_202_ACCEPTED)
async def send_test_event(request: Request) -> None:
    """Send a `test` event to every webhook."""
    await request.app.state.notifier.emit("test", "Test notification from CertFabric")
