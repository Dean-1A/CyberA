"""Versioned Investigation runtime settings; null always means unlimited."""

from typing import Literal

from dispatcher_contracts import AgentBudget
from pydantic import BaseModel, ConfigDict, Field, field_validator

# 场景登记的唯一来源（场景名 → 可配置阶段）。model_settings 的校验、
# 设置页接口元数据和前端下拉都从这里派生；新增场景只需加一行。
SCENARIO_STAGES = {
    "dast": {"reason", "explore", "approval"},
}
ScenarioName = Literal[tuple(SCENARIO_STAGES)]


class StageBudgets(BaseModel):
    model_config = ConfigDict(extra="forbid")

    explore: AgentBudget = Field(
        default_factory=lambda: AgentBudget(max_seconds=1200, max_turns=100)
    )
    reason: AgentBudget = Field(
        default_factory=lambda: AgentBudget(max_seconds=180, max_turns=20)
    )
    conclude: AgentBudget = Field(
        default_factory=lambda: AgentBudget(max_seconds=90, max_turns=5)
    )
    # 场景级项目总时限；None 表示沿用部署默认或绑定自己的环境变量。
    project_timeout_seconds: int | None = Field(default=None, ge=60)

    def for_stage(self, stage: str) -> AgentBudget:
        if stage.endswith("_conclude"):
            return self.conclude
        aliases = {"decide": "reason", "execute": "explore"}
        return getattr(self, aliases.get(stage, stage))


class AgentRuntimeSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # Explicit rollout gate: old projects and in-flight frozen Runs are never rewritten.
    enabled: bool = False
    scenarios: dict[ScenarioName, StageBudgets] = Field(
        default_factory=lambda: {
            name: StageBudgets() for name in SCENARIO_STAGES
        }
    )
    debounce_seconds: int = Field(default=2, strict=True, ge=0, le=60)
    min_reason_interval_seconds: int = Field(default=15, strict=True, ge=1, le=300)

    @field_validator("scenarios", mode="before")
    @classmethod
    def parse_scenario_budgets(cls, value):
        if not isinstance(value, dict):
            return value
        return {
            name: StageBudgets.model_validate(stages)
            for name, stages in value.items()
        }

    def budget(self, scenario: str, stage: str) -> AgentBudget:
        defaults = StageBudgets()
        return self.scenarios.get(scenario, defaults).for_stage(stage)

    def project_timeout(self, scenario: str) -> int | None:
        defaults = StageBudgets()
        return self.scenarios.get(scenario, defaults).project_timeout_seconds
