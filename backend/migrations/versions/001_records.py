from alembic import op
import sqlalchemy as sa

revision = "001"
down_revision = None


def upgrade():
    if not sa.inspect(op.get_bind()).has_table("records"):
        op.create_table(
            "records",
            sa.Column("scope", sa.String, primary_key=True),
            sa.Column("kind", sa.String, primary_key=True),
            sa.Column("key", sa.String, primary_key=True),
            sa.Column("data", sa.JSON, nullable=False),
            sa.Column("blob", sa.LargeBinary),
        )


def downgrade():
    raise RuntimeError("Restore a verified backup to roll back the initial schema")
