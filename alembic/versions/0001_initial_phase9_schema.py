"""Initial Phase 9 persistent schema

Revision ID: 0001_phase9_initial
Revises: None
Create Date: 2026-12-28 06:00:00+00:00
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0001_phase9_initial"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_JSON = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "audit_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("event_id", sa.String(length=64), nullable=False),
        sa.Column("sequence_number", sa.Integer(), nullable=False),
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("timestamp", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("event_type", sa.String(length=128), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=False),
        sa.Column("correlation_id", sa.String(length=128), nullable=False),
        sa.Column("target", sa.String(length=256), nullable=False),
        sa.Column("policy_decision_id", sa.String(length=64), nullable=False),
        sa.Column("threat_category", sa.String(length=64), nullable=False),
        sa.Column("metadata_json", _JSON, nullable=False),
        sa.Column("prev_hash", sa.String(length=128), nullable=False),
        sa.Column("record_hash", sa.String(length=128), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("event_id"),
        sa.UniqueConstraint("sequence_number"),
    )
    op.create_index("ix_audit_events_event_id", "audit_events", ["event_id"])
    op.create_index("ix_audit_events_sequence_number", "audit_events", ["sequence_number"])
    op.create_index("ix_audit_events_timestamp", "audit_events", ["timestamp"])
    op.create_index("ix_audit_events_created_at", "audit_events", ["created_at"])
    op.create_index("ix_audit_events_event_type", "audit_events", ["event_type"])
    op.create_index("ix_audit_events_severity", "audit_events", ["severity"])
    op.create_index("ix_audit_events_outcome", "audit_events", ["outcome"])
    op.create_index("ix_audit_events_actor_id", "audit_events", ["actor_id"])
    op.create_index("ix_audit_events_policy_decision_id", "audit_events", ["policy_decision_id"])

    op.create_table(
        "security_alerts",
        sa.Column("alert_id", sa.String(length=64), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("related_event_ids", _JSON, nullable=False),
        sa.Column("first_observed_at", sa.String(length=64), nullable=False),
        sa.Column("last_observed_at", sa.String(length=64), nullable=False),
        sa.Column("occurrence_count", sa.Integer(), nullable=False),
        sa.Column("acknowledged_by", sa.String(length=128), nullable=True),
        sa.Column("acknowledged_at", sa.String(length=64), nullable=True),
        sa.Column("resolved_by", sa.String(length=128), nullable=True),
        sa.Column("resolved_at", sa.String(length=64), nullable=True),
        sa.Column("resolution_note", sa.String(length=256), nullable=True),
        sa.PrimaryKeyConstraint("alert_id"),
    )
    op.create_index("ix_security_alerts_rule_id", "security_alerts", ["rule_id"])
    op.create_index("ix_security_alerts_severity", "security_alerts", ["severity"])
    op.create_index("ix_security_alerts_actor_id", "security_alerts", ["actor_id"])
    op.create_index("ix_security_alerts_status", "security_alerts", ["status"])
    op.create_index("ix_security_alerts_dedup", "security_alerts", ["rule_id", "actor_id", "status"])

    op.create_table(
        "policy_sets",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("policy_set_id", sa.String(length=64), nullable=False),
        sa.Column("version", sa.String(length=32), nullable=False),
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("description", sa.String(length=512), nullable=False),
        sa.Column("default_protected_outcome", sa.String(length=64), nullable=False),
        sa.Column("rules_json", _JSON, nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("policy_set_id", "version", name="uq_policy_set_id_version"),
    )
    op.create_index("ix_policy_sets_policy_set_id", "policy_sets", ["policy_set_id"])
    op.create_index("ix_policy_sets_is_active", "policy_sets", ["is_active"])

    op.create_table(
        "policy_decisions",
        sa.Column("decision_id", sa.String(length=64), nullable=False),
        sa.Column("outcome", sa.String(length=64), nullable=False),
        sa.Column("policy_id", sa.String(length=64), nullable=False),
        sa.Column("policy_version", sa.String(length=32), nullable=False),
        sa.Column("reason_code", sa.String(length=64), nullable=False),
        sa.Column("explanation", sa.String(length=512), nullable=False),
        sa.Column("evaluated_principal_id", sa.String(length=128), nullable=False),
        sa.Column("evaluated_principal_type", sa.String(length=32), nullable=False),
        sa.Column("requested_action", sa.String(length=64), nullable=False),
        sa.Column("target", sa.String(length=256), nullable=False),
        sa.Column("relevant_threat_rules", _JSON, nullable=False),
        sa.Column("matched_policy_ids", _JSON, nullable=False),
        sa.Column("evidence_refs", _JSON, nullable=False),
        sa.Column("timestamp", sa.String(length=64), nullable=False),
        sa.Column("latency_ms", sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint("decision_id"),
    )
    op.create_index("ix_policy_decisions_outcome", "policy_decisions", ["outcome"])
    op.create_index("ix_policy_decisions_policy_id", "policy_decisions", ["policy_id"])
    op.create_index(
        "ix_policy_decisions_evaluated_principal_id",
        "policy_decisions",
        ["evaluated_principal_id"],
    )
    op.create_index("ix_policy_decisions_timestamp", "policy_decisions", ["timestamp"])

    op.create_table(
        "registered_agents",
        sa.Column("agent_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.String(length=512), nullable=False),
        sa.Column("framework", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("secret_digest", sa.String(length=128), nullable=False),
        sa.Column("scoped_permissions", _JSON, nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("rotated_at", sa.Float(), nullable=True),
        sa.Column("expires_at", sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint("agent_id"),
    )
    op.create_index("ix_registered_agents_status", "registered_agents", ["status"])
    op.create_index("ix_registered_agents_expires_at", "registered_agents", ["expires_at"])

    op.create_table(
        "auth_sessions",
        sa.Column("session_id", sa.String(length=128), nullable=False),
        sa.Column("principal_type", sa.String(length=32), nullable=False),
        sa.Column("principal_id", sa.String(length=128), nullable=False),
        sa.Column("scoped_permissions", _JSON, nullable=False),
        sa.Column("expires_at", sa.Float(), nullable=False),
        sa.Column("revoked_at", sa.Float(), nullable=True),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint("session_id"),
    )
    op.create_index("ix_auth_sessions_principal_id", "auth_sessions", ["principal_id"])
    op.create_index("ix_auth_sessions_expires_at", "auth_sessions", ["expires_at"])
    op.create_index("ix_auth_sessions_revoked_at", "auth_sessions", ["revoked_at"])


def downgrade() -> None:
    op.drop_table("auth_sessions")
    op.drop_table("registered_agents")
    op.drop_table("policy_decisions")
    op.drop_table("policy_sets")
    op.drop_table("security_alerts")
    op.drop_table("audit_events")
