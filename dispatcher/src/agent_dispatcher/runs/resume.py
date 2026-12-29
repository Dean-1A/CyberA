"""Read-only session recovery inspection. A successful check is not a resume lease."""

import json
from pathlib import PurePosixPath

from dispatcher_contracts import RuntimeSpec, canonical_sha256
from pydantic import BaseModel, Field
from sqlalchemy import select

from agent_dispatcher.persistence import agent_runs
from agent_dispatcher.runs.paths import RunPaths
from agent_dispatcher.runs.rows import DispatcherNotFound

MAX_SESSION_BYTES = 32 * 1024 * 1024
MAX_SESSION_LINE_BYTES = 4 * 1024 * 1024


class ResumeCheckError(ValueError):
    """A stable public reason code; never expose worker file contents."""


class ResumeCheckRequest(BaseModel):
    run_ids: list[str] = Field(min_length=1, max_length=100)


class ResumeCheck(BaseModel):
    run_id: str
    recoverable: bool = False
    reason: str | None = None
    session_id: str | None = None
    environment_id: str | None = None
    external_id: str | None = None


class ResumeChecks(BaseModel):
    checks: list[ResumeCheck]


def _invalid_constant(_value):
    raise ValueError("non-JSON constant")


def validate_session(content: bytes, ref: dict) -> None:
    if not 0 < len(content) <= MAX_SESSION_BYTES:
        raise ResumeCheckError("session_file_size_invalid")
    try:
        lines = content.decode("utf-8").splitlines()
        if not lines or len(lines) > 100000:
            raise ValueError
        header = None
        for index, line in enumerate(lines):
            if not line or len(line.encode("utf-8")) > MAX_SESSION_LINE_BYTES:
                raise ValueError
            record = json.loads(line, parse_constant=_invalid_constant)
            if (not isinstance(record, dict) or not isinstance(record.get("type"), str)
                    or not record["type"]):
                raise ValueError
            if index == 0:
                header = record
            elif record["type"] == "session":
                raise ValueError
    except (ValueError, UnicodeError, RecursionError):
        raise ResumeCheckError("session_jsonl_invalid") from None
    if (header.get("type") != "session" or header.get("id") != ref["id"]
            or header.get("cwd") != ref["cwd"] or type(header.get("version")) is not int
            or header["version"] not in {1, 2, 3}):
        raise ResumeCheckError("session_header_mismatch")


def _snapshot(service, run_id, client_id):
    with service.database.connection() as conn:
        row = conn.execute(select(agent_runs).where(
            agent_runs.c.namespace == service.config.namespace,
            agent_runs.c.client_id == client_id,
            agent_runs.c.id == run_id,
        )).mappings().one_or_none()
        if row is None:
            raise DispatcherNotFound("Run does not exist")
        origin = row["llm_session_origin"]
        source = conn.execute(select(agent_runs).where(
            agent_runs.c.namespace == service.config.namespace,
            agent_runs.c.client_id == client_id,
            agent_runs.c.id == origin,
        )).mappings().one_or_none() if origin else None
        return dict(row), dict(source) if source else None


def check_many(service, runtime, run_ids, client_id):
    # Authorize the complete batch before probing any external file.
    snapshots = [_snapshot(service, run_id, client_id) for run_id in run_ids]
    checks = []
    for run_id, snapshot in zip(run_ids, snapshots):
        result = ResumeCheck(run_id=run_id)
        try:
            row, source = snapshot
            if row["status"] not in {"failed", "cancelled", "yielded", "succeeded"}:
                raise ResumeCheckError("run_not_terminal")
            if not source or not source["llm_session_json"]:
                raise ResumeCheckError("session_reference_missing")
            try:
                ref = json.loads(source["llm_session_json"])
                if not isinstance(ref, dict):
                    raise ValueError
            except (ValueError, TypeError):
                raise ResumeCheckError("session_reference_invalid") from None
            if ref.get("initialized") is not True:
                raise ResumeCheckError("session_not_initialized")
            if any(not isinstance(ref.get(k), str) or not ref[k]
                   for k in ("id", "path", "cwd", "home", "external_id", "environment_id")):
                raise ResumeCheckError("session_reference_invalid")
            paths = RunPaths.for_attempt(source["id"], 1)
            if (ref["path"] != paths.home + "/.pi/agent/dispatcher/session.jsonl"
                    or ref["home"] != paths.home or ref["cwd"] != paths.work
                    or not PurePosixPath(ref["path"]).is_absolute()):
                raise ResumeCheckError("session_path_invalid")
            environment = runtime.get(ref["environment_id"], client_id)
            if environment.external_id != ref["external_id"]:
                raise ResumeCheckError("session_environment_mismatch")
            spec = RuntimeSpec.model_validate(json.loads(row["spec_json"])["runtime"])
            if (environment.runtime_kind != spec.kind
                    or environment.spec_sha256 != canonical_sha256(spec)):
                raise ResumeCheckError("runtime_spec_mismatch")
            state = getattr(environment.state, "value", environment.state)
            if state not in {"active", "stopped"}:
                raise ResumeCheckError("environment_not_resumable")
            handle = runtime.handle(environment.id, client_id)
            if (handle.id, handle.external_id) != (ref["environment_id"], ref["external_id"]):
                raise ResumeCheckError("session_environment_mismatch")
            content = runtime.read_resume_session(handle, ref["path"])
            validate_session(content, ref)
            # A concurrent environment/session replacement must not pass on stale data.
            current = runtime.get(environment.id, client_id)
            if (_snapshot(service, run_id, client_id) != snapshot
                    or current != environment):
                raise ResumeCheckError("resume_state_changed")
            result.recoverable = True
            result.session_id = ref["id"]
            result.environment_id = environment.id
            result.external_id = environment.external_id
        except ResumeCheckError as exc:
            result.reason = str(exc)
        except LookupError:
            result.reason = "environment_missing"
        except NotImplementedError:
            result.reason = "runtime_resume_check_unsupported"
        except Exception:
            # Fail closed without returning credentials, file bodies or Docker errors.
            result.reason = "resume_check_unavailable"
        checks.append(result)
    return ResumeChecks(checks=checks)
