"""Unified MySQL 5.7 schema. No ORM, foreign keys, CHECKs or JSON indexes.

Identifiers use ascii_bin; human/source-derived keys use utf8mb4_bin. SQL DDL
is rendered from this metadata so code and deployment stay aligned
share the same table/column names.
"""

# This module is the public table namespace: every import below is a re-export.
# ruff: noqa: F401

from ._ddl import render_schema as render_schema
from ._shared import digest as digest
from ._shared import identifier as identifier
from ._shared import json_column as json_column
from ._shared import metadata as metadata
from ._shared import number as number
from ._shared import parent_key as parent_key
from ._shared import pk as pk
from ._shared import string as string
from ._shared import table as table
from ._shared import text_column as text_column
from ._shared import timestamp as timestamp
from ._shared import unique as unique
from .core import (
    login_profiles,
    model_settings,
    project_read_endpoints,
    project_runs,
    projects,
)
from .investigation import (
    investigation_asset_observations,
    investigation_asset_relations,
    investigation_assets,
    investigation_dast_entries,
    investigation_dast_identities,
    investigation_digest_heads,
    investigation_digest_versions,
    investigation_fact_assets,
    investigation_fact_observations,
    investigation_facts,
    investigation_finding_assets,
    investigation_finding_context,
    investigation_finding_facts,
    investigation_finding_occurrences,
    investigation_finding_traffic,
    investigation_goals,
    investigation_harnesses,
    investigation_hints,
    investigation_hypotheses,
    investigation_intent_assets,
    investigation_intent_edges,
    investigation_intents,
    investigation_intercept_rules,
    investigation_oob_probes,
    investigation_passive_signals,
    investigation_planning_events,
    investigation_playbooks,
    investigation_primitives,
    investigation_project_assets,
    investigation_project_outcomes,
    investigation_project_policies,
    investigation_project_scopes,
    investigation_projects,
    investigation_review_queue,
    investigation_subgoals,
    investigation_tool_receipts,
)
from .security import (
    security_findings,
)

INVESTIGATION_PRODUCT_TABLES = (
    investigation_finding_traffic,
    investigation_finding_facts,
    investigation_finding_assets,
    investigation_finding_occurrences,
    investigation_finding_context,
    investigation_fact_observations,
    investigation_fact_assets,
    investigation_intent_assets,
    investigation_asset_relations,
    investigation_asset_observations,
    investigation_project_assets,
    investigation_passive_signals,
    investigation_project_policies,
    investigation_project_scopes,
    investigation_harnesses,
    investigation_primitives,
    investigation_hypotheses,
    investigation_oob_probes,
    investigation_review_queue,
    investigation_project_outcomes,
)


SCHEMA_TABLES = frozenset(metadata.tables)
