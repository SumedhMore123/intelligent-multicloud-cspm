"""Add durable execution-claim fields; do not apply outside a reviewed database."""
from alembic import op
import sqlalchemy as sa

revision = "20261208_02"
down_revision = "20261208_01"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("execution_jobs", sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("execution_jobs", sa.Column("claim_token", sa.String(length=64), nullable=True))
    op.add_column("execution_jobs", sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"))
    op.create_index("ix_execution_jobs_claimed_at", "execution_jobs", ["claimed_at"])
    op.create_index("ix_execution_jobs_claim_token", "execution_jobs", ["claim_token"])


def downgrade():
    op.drop_index("ix_execution_jobs_claim_token", table_name="execution_jobs")
    op.drop_index("ix_execution_jobs_claimed_at", table_name="execution_jobs")
    op.drop_column("execution_jobs", "attempt_count")
    op.drop_column("execution_jobs", "claim_token")
    op.drop_column("execution_jobs", "claimed_at")
