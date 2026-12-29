"""Operator-owned, declarative submission profiles; never fetched by the agent."""

import json
import os
import re
from importlib import resources
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ReportField(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    label: str = Field(min_length=1, max_length=80, pattern=r"^[^\r\n]+$")
    required: bool = True
    guidance: str = Field(min_length=1, max_length=4000)


class AssetSource(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    url: str
    start_marker: str
    end_marker: str
    tiers: list[str]


class AssetCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    label: str
    tier: str
    source_text: str


class AssetCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    source_url: str
    captured_on: str
    source_sha256: str
    assets: list[AssetCandidate]


class TypeSource(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    url: str
    field_label: str


class TypeOption(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    path: list[str] = Field(min_length=1)
    occurrence: int = Field(default=1, ge=1)
    platform_id: str | None = None

    @model_validator(mode="after")
    def nonempty_labels(self):
        if any(not label.strip() or "\n" in label for label in self.path):
            raise ValueError("invalid type label")
        return self


class TypeCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    source_url: str
    captured_on: str
    source_sha256: str
    complete: bool
    options: list[TypeOption] = Field(min_length=1)

    @model_validator(mode="after")
    def distinct_options(self):
        keys = [(tuple(option.path), option.occurrence) for option in self.options]
        if len(set(keys)) != len(keys):
            raise ValueError("duplicate type option identity")
        return self


class ReportProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str = Field(pattern=r"^[a-z][a-z0-9-]{0,63}$")
    name: str = Field(min_length=1, max_length=100)
    version: str = Field(min_length=1, max_length=80)
    format: Literal["project", "src"] = "src"
    detail_level: Literal["concise", "detailed"] = "concise"
    redact_evidence: bool = False
    require_poc: bool = False
    submission_url: str = ""
    reviewed_on: str = ""
    sources: list[str] = Field(default_factory=list)
    fields: list[ReportField] = Field(default_factory=list)
    rules: list[str] = Field(default_factory=list)
    attachment_formats: list[str] = Field(default_factory=list)
    attachment_max_mb: int | None = Field(default=None, gt=0)
    asset_source: AssetSource | None = None
    asset_catalog: AssetCatalog | None = None
    type_source: TypeSource | None = None
    type_catalog: TypeCatalog | None = None

    @model_validator(mode="after")
    def unique_fields(self):
        if self.format == "src" and not self.fields:
            raise ValueError("SRC profile requires fields")
        for key in ("id", "label"):
            values = [getattr(field, key) for field in self.fields]
            if len(values) != len(set(values)):
                raise ValueError(f"duplicate field {key}")
        return self


def load_profile(profile_id):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", profile_id):
        raise ValueError("invalid report profile")
    directory = os.environ.get("CYBER_AGENT_REPORT_PROFILES_DIR")
    custom = Path(directory) / f"{profile_id}.json" if directory else None
    if custom is not None and custom.is_file():
        content = custom.read_text(encoding="utf-8")
    else:
        source = resources.files("cyber_agent.reports").joinpath("profiles", f"{profile_id}.json")
        if not source.is_file():
            raise ValueError("unknown report profile")
        content = source.read_text(encoding="utf-8")
    return parse_profile(profile_id, content)


def parse_profile(profile_id, content):
    profile = ReportProfile.model_validate_json(content)
    if profile.id != profile_id:
        raise ValueError("profile id does not match filename")
    if len(profile.model_dump_json().encode("utf-8")) > 32000:
        raise ValueError("report profile too large")
    return profile


def list_profiles():
    names = {p.name[:-5] for p in resources.files("cyber_agent.reports").joinpath("profiles").iterdir()
             if p.name.endswith(".json")}
    directory = os.environ.get("CYBER_AGENT_REPORT_PROFILES_DIR")
    if directory:
        names.update(p.stem for p in Path(directory).glob("*.json"))
    return [load_profile(name) for name in sorted(names)]


def profile_context(profile):
    return json.dumps(profile.model_dump(mode="json"), ensure_ascii=False, indent=2)


def report_sections(markdown):
    """Split level-two sections once, preserving raw Markdown and field content."""
    sections = [{"number": None, "markdown": "", "content": ""}]
    fence = None
    for line in markdown.splitlines(keepends=True):
        match = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line.rstrip("\r\n"))
        content = ""
        if fence is not None:
            if match and match[1][0] == fence[0] and len(match[1]) >= fence[1] and not match[2].strip():
                fence = None
            elif line.strip():
                content = "[evidence code]\n"
        elif match:
            fence = (match[1][0], len(match[1]))
        else:
            heading = re.match(r"^## (.+)", line)
            if heading:
                number = None
                if heading[1].startswith("提交报告 "):
                    submission = re.fullmatch(r"提交报告 ([1-9]\d*)[：:]\s*\S.*", heading[1].strip())
                    if submission is None:
                        raise ValueError("SRC submission requires a numbered title")
                    number = int(submission[1])
                sections.append({"number": number, "markdown": "", "content": ""})
            content = line
        sections[-1]["markdown"] += line
        sections[-1]["content"] += content
    if fence is not None:
        raise ValueError("report has an unclosed code fence")
    return sections


def validate_submission(markdown, profile):
    """Check every submission's fields, without claiming evidence verification."""
    if profile.format != "src":
        return
    sections = report_sections(markdown)
    submissions = [section for section in sections if section["number"] is not None]
    numbers = [section["number"] for section in submissions]
    if len(numbers) != len(set(numbers)):
        raise ValueError("SRC report has duplicate submission numbers")
    if not submissions and not any(re.search(r"(?m)^## 待补材料\s*$", section["content"]) for section in sections):
        raise ValueError("SRC report has no submissions or evidence gaps")
    for section in submissions:
        fields = re.split(r"(?m)^### ([^\n]+)\n?", section["content"])
        contents = {}
        for label, body in zip(fields[1::2], fields[2::2]):
            label = label.strip()
            if label in contents:
                raise ValueError("SRC submission has duplicate fields")
            contents[label] = body.strip()
        required = {field.label for field in profile.fields if field.required}
        required.add("证据与提交状态")
        if not required.issubset(contents):
            raise ValueError("SRC submission is missing required fields")
        if any(not contents[label] for label in required):
            raise ValueError("SRC submission has empty required fields")
