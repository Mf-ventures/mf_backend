"""equipment model_name

Revision ID: 0004_equipment_model_name
Revises: 0003_equipment_tonnage_status
Create Date: 2026-12-10

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0004_equipment_model_name"
down_revision: Union[str, None] = "0003_equipment_tonnage_status"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("equipment", sa.Column("model_name", sa.String(150), nullable=True))


def downgrade() -> None:
    op.drop_column("equipment", "model_name")
