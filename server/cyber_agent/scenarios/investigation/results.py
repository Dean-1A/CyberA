from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator

from cyber_agent.scenarios.investigation.models import FactInput


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ConcludeIntentResult(StrictModel):
    fact: FactInput


class CompleteGoalArguments(StrictModel):
    from_facts: list[str] = Field(min_length=1)
    description: str = Field(min_length=1)

    @field_validator("from_facts")
    @classmethod
    def unique_sources(cls, value: list[str]) -> list[str]:
        cleaned = [item.strip() for item in value]
        if any(not item for item in cleaned) or len(cleaned) != len(set(cleaned)):
            raise ValueError("from_facts must contain unique non-empty ids")
        return cleaned


class SaveCheckpointArguments(StrictModel):
    summary: str = Field(min_length=1, max_length=16000)
    artifact_paths: list[str] = Field(default_factory=list, max_length=32)
    # True 时仅当 Run 未获浏览器权限且任务确需项目浏览器：收口为 needs_browser，
    # 由 Decide 决定是否授权后续 Step；不改变当前 Run 的权限。
    needs_browser: StrictBool = False
    # True 时运行环境故障（沙箱网络、代理、TLS、工具缺失或平台后端熔断）使任务无法继续：
    # Step 以 infrastructure_blocked 结束，由 Decide 决定是否另行安排，不找人。
    infrastructure_blocked: StrictBool = False


class FinishIntentArguments(StrictModel):
    fact_ids: list[str] = Field(min_length=1, max_length=32)
    summary: str = Field(min_length=1, max_length=16000)
    # Compatibility: models sometimes attach artifact paths at the top level.
    # Cited Facts already carry their own artifacts; accepting the field keeps
    # one stray key from rejecting the whole run.
    artifacts: list[str] = Field(default_factory=list, max_length=16)


class LedgerFinishIntentArguments(FinishIntentArguments):
    # Empty citations are accepted only with this Step's backed ledger evidence
    # (binding.step_ledger_evidence).
    fact_ids: list[str] = Field(default_factory=list, max_length=32)


class FinishDecideArguments(StrictModel):
    summary: str = Field(min_length=1, max_length=4000)


RESULT_MODELS = {
    "conclude_intent": ConcludeIntentResult,
    "complete_goal": CompleteGoalArguments,
    "save_checkpoint": SaveCheckpointArguments,
    "finish_intent": FinishIntentArguments,
    "finish_decide": FinishDecideArguments,
}
