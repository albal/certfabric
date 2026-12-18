"""Webhook kinds: Slack webhooks keep their URL encrypted

Revision ID: 0009
Revises: 0008
"""

import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"


def upgrade() -> None:
    with op.batch_alter_table("webhooks") as batch:
        batch.add_column(sa.Column("kind", sa.String, nullable=False, server_default="generic"))
        batch.add_column(sa.Column("encrypted_url", sa.Text))
        batch.alter_column("url", existing_type=sa.String, nullable=True)


def downgrade() -> None:
    # A Slack webhook's URL exists only encrypted, so it cannot survive the downgrade.
    op.execute("DELETE FROM webhooks WHERE url IS NULL")
    with op.batch_alter_table("webhooks") as batch:
        batch.alter_column("url", existing_type=sa.String, nullable=False)
        batch.drop_column("encrypted_url")
        batch.drop_column("kind")
