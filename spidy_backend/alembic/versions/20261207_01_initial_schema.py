"""Initial SPIDY normalized schema; downgrade is only for disposable databases."""
from alembic import op
from sqlalchemy import ForeignKeyConstraint, UniqueConstraint
from spidy_backend.app.db.base import Base
import spidy_backend.app.db.models.domain  # noqa: F401
revision = "20261207_01"
down_revision = None
branch_labels = None
depends_on = None
_SUBSEQUENT_REVISION_TABLES = {"assistant_conversations", "assistant_messages"}


def _initial_tables():
    return [
        table for table in Base.metadata.sorted_tables
        if table.name not in _SUBSEQUENT_REVISION_TABLES
    ]


def upgrade():
    # Use metadata's FK-sorted order, but create each known SPIDY table explicitly.
    # This never recreates existing tables and never touches unrelated tables.
    for table in _initial_tables():
        constraints = [
            constraint.copy()
            for constraint in list(table.constraints)
            if isinstance(constraint, ForeignKeyConstraint)
            or (isinstance(constraint, UniqueConstraint) and len(constraint.columns) > 1)
        ]
        op.create_table(
            table.name,
            *(column.copy() for column in table.columns),
            *constraints,
            mysql_charset="utf8mb4",
        )


def downgrade():
    # Deliberately restricted to the tables introduced by this revision. This is
    # destructive and is documented as suitable only for disposable databases.
    for table in reversed(_initial_tables()):
        op.drop_table(table.name)
