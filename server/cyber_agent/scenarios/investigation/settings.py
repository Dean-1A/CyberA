"""Project settings an operator picks at creation and may change while an
investigation runs. Each setting belongs to the capability it acts through, so
a project sees and accepts only the settings that do something for it; all of
them are columns of investigation_projects.

- ``decide_quiet_mode`` (``quiet_decide``): hold back event-woken Decides while
  Execute runs and the open-goal set is unchanged (fgs.scheduler.quiet_skip).
  Off by default; the operator turns it on per project.
- ``egress_pacing`` (``recorded_egress``): active pacing at the recording
  gateway. The caller republishes the gateway map once a change commits
  (investigation.pacing.republish), never from inside the transaction.
- ``egress_headers`` (``recorded_egress``): per-project custom User-Agent and
  request headers applied by the recording gateway. The caller republishes
  once a change commits (investigation.request_headers.republish).
- ``operator_attended`` (``operator_questions``): someone answers questions
  Execute asks with ask_operator (investigation.operator_ask). Off by default;
  a Run drafted while it is off gets no ask_operator.
"""

from pydantic import Field, model_validator
from sqlalchemy import select, update

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import request_headers
from cyber_agent.scenarios.investigation.models import StrictModel
from cyber_agent.scenarios.investigation.pacing import EgressPacing
from cyber_agent.scenarios.investigation.request_headers import EgressHeadersConfig

PROJECTS = t.investigation_projects
# Setting -> the project capability it depends on.
CAPABILITY = {
    "decide_quiet_mode": "quiet_decide",
    "egress_pacing": "recorded_egress",
    "egress_headers": "recorded_egress",
    "operator_attended": "operator_questions",
}
# Settings whose database column name differs from the API key.
COLUMN = {
    "egress_headers": "egress_headers_json",
}


class InvestigationSettings(StrictModel):
    """Switches every investigation scene's creation request accepts
    (core.projects.models.INVESTIGATION_SETTINGS); the defaults are what a
    project gets without them."""

    decide_quiet_mode: bool = Field(default=False, strict=True)
    operator_attended: bool = Field(default=False, strict=True)


class ProjectSettings(InvestigationSettings):
    """Every creation-time setting, for scenes that also pace egress (DAST)."""

    egress_pacing: EgressPacing = "off"
    egress_headers: EgressHeadersConfig | None = None


class ProjectSettingsUpdate(StrictModel):
    """A partial change: settings left out keep their value."""

    decide_quiet_mode: bool | None = Field(default=None, strict=True)
    egress_pacing: EgressPacing | None = None
    egress_headers: EgressHeadersConfig | None = None
    operator_attended: bool | None = Field(default=None, strict=True)

    @model_validator(mode="after")
    def something_to_change(self):
        if not self.model_dump(exclude_none=True):
            raise ValueError("send at least one setting")
        return self


def available(project):
    return [name for name, capability in CAPABILITY.items() if capability in project.capabilities]


def load(conn, project) -> dict:
    """The settings this project has, by name; empty when none apply."""
    names = available(project)
    if not names:
        return {}
    columns = [PROJECTS.c[COLUMN.get(name, name)].label(name) for name in names]
    row = conn.execute(
        select(*columns).where(PROJECTS.c.project_id == project.id)
    ).mappings().one()
    loaded = dict(row)
    if "egress_headers" in loaded:
        loaded["egress_headers"] = request_headers.normalize(loaded["egress_headers"])
    return loaded


def save(conn, project, changes: dict) -> dict:
    """Write ``changes`` (setting name -> value); a setting the project has no
    capability for is refused, not ignored."""
    values = {}
    for name, value in changes.items():
        project.require_capability(CAPABILITY[name])
        column = COLUMN.get(name, name)
        if name == "egress_headers":
            values[column] = request_headers.to_storage(value)
        else:
            values[column] = value
    if values:
        conn.execute(update(PROJECTS).where(PROJECTS.c.project_id == project.id).values(**values))
    return load(conn, project)
