"""Local filesystem governance for container/dast/skills/ (list, lint, eval)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from cyber_agent.cli_app.client import find_repo_root
from cyber_agent.cli_app.errors import CliError, UsageError
from cyber_agent.cli_app.output import OutputRenderer

_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
_BASEDIR_PATH_RE = re.compile(r"\{baseDir\}/([A-Za-z0-9._/\-]+)")
_LEGACY_INSERT_ASSETS_RE = re.compile(r"\binsert_assets\b")
_VALID_CASE_TYPES = {"routing", "execution", "negative"}


def resolve_skills_dir(explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit).expanduser().resolve()
        if not path.is_dir():
            raise UsageError(f"Skills directory does not exist: {path}")
        return path
    repo_root = find_repo_root()
    if repo_root is not None:
        candidate = repo_root / "container" / "dast" / "skills"
        if candidate.is_dir():
            return candidate
    fallback = Path.cwd() / "container" / "dast" / "skills"
    if fallback.is_dir():
        return fallback
    raise CliError(
        "Could not locate container/dast/skills directory; pass --dir PATH",
        exit_code=1,
    )


def discover_skill_dirs(skills_dir: Path) -> list[Path]:
    dirs = [
        p
        for p in sorted(skills_dir.iterdir())
        if p.is_dir() and not p.name.startswith(".") and p.name != "__pycache__"
    ]
    return dirs


def parse_frontmatter(text: str) -> tuple[dict[str, Any] | None, str, str | None]:
    """Return (frontmatter_dict, body, error_message)."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, text, "missing YAML frontmatter opening '---'"
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return None, text, "unterminated YAML frontmatter (missing closing '---')"
    raw_yaml = "\n".join(lines[1:end_idx])
    body = "\n".join(lines[end_idx + 1 :])
    try:
        parsed = yaml.safe_load(raw_yaml)
    except yaml.YAMLError as exc:
        return None, body, f"invalid YAML frontmatter: {exc}"
    if not isinstance(parsed, dict):
        return None, body, "YAML frontmatter must be a mapping"
    return parsed, body, None


def validate_eval_cases(
    cases_path: Path, *, expected_skill: str | None = None
) -> tuple[list[dict[str, Any]], list[str]]:
    """Validate evals/cases.json against EVALS.md schema. Returns (cases, errors)."""
    errors: list[str] = []
    try:
        raw = json.loads(cases_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [], [f"evals/cases.json is not valid JSON: {exc}"]

    if not isinstance(raw, dict):
        return [], ["evals/cases.json root must be a JSON object"]

    if expected_skill and raw.get("skill") and raw.get("skill") != expected_skill:
        errors.append(
            f"evals/cases.json skill={raw.get('skill')!r} != dirname {expected_skill!r}"
        )

    cases = raw.get("cases")
    if not isinstance(cases, list):
        return [], [*errors, "evals/cases.json must contain a 'cases' list"]

    seen_ids: set[str] = set()
    valid_cases: list[dict[str, Any]] = []
    for idx, case in enumerate(cases):
        if not isinstance(case, dict):
            errors.append(f"evals/cases.json cases[{idx}] must be an object")
            continue
        cid = case.get("id")
        ctype = case.get("type")
        cinput = case.get("input")
        cexpect = case.get("expect")
        cjudge = case.get("judge")

        if not isinstance(cid, str) or not cid.strip():
            errors.append(f"evals/cases.json cases[{idx}] missing non-empty 'id'")
        elif cid in seen_ids:
            errors.append(f"evals/cases.json duplicate case id {cid!r}")
        else:
            seen_ids.add(cid)

        if ctype not in _VALID_CASE_TYPES:
            errors.append(
                f"evals/cases.json case {cid or idx}: invalid type {ctype!r} "
                f"(expected routing|execution|negative)"
            )

        if not isinstance(cinput, str) or not cinput.strip():
            errors.append(f"evals/cases.json case {cid or idx}: missing 'input'")

        if not isinstance(cjudge, str) or not cjudge.strip():
            errors.append(f"evals/cases.json case {cid or idx}: missing 'judge'")

        if not isinstance(cexpect, dict):
            errors.append(f"evals/cases.json case {cid or idx}: missing 'expect' object")
        else:
            if "skill" not in cexpect:
                errors.append(
                    f"evals/cases.json case {cid or idx}: expect missing 'skill' key"
                )
            elif ctype == "negative":
                skill_val = cexpect.get("skill")
                if skill_val is not None and (
                    not isinstance(skill_val, str) or not skill_val.strip()
                ):
                    errors.append(
                        f"evals/cases.json case {cid or idx}: negative case expect.skill must be null or a non-empty string"
                    )
            elif ctype in {"routing", "execution"} and (
                not isinstance(cexpect.get("skill"), str)
                or not cexpect["skill"].strip()
            ):
                errors.append(
                    f"evals/cases.json case {cid or idx}: {ctype} case expect.skill must be a non-empty string"
                )
            if "forbidden" in cexpect and not isinstance(cexpect["forbidden"], list):
                errors.append(
                    f"evals/cases.json case {cid or idx}: expect.forbidden must be a list"
                )
        valid_cases.append(case)

    return valid_cases, errors


def _count_files(directory: Path) -> int:
    if not directory.is_dir():
        return 0
    return sum(
        1
        for p in directory.rglob("*")
        if p.is_file() and not p.name.startswith(".") and "__pycache__" not in p.parts
    )


def _eval_case_count(skill_dir: Path) -> int:
    cases_path = skill_dir / "evals" / "cases.json"
    if not cases_path.is_file():
        return 0
    try:
        raw = json.loads(cases_path.read_text(encoding="utf-8"))
        cases = raw.get("cases", []) if isinstance(raw, dict) else []
        return len(cases) if isinstance(cases, list) else 0
    except Exception:
        return 0


def cmd_skill_list(args, renderer: OutputRenderer) -> int:
    skills_dir = resolve_skills_dir(args.dir)
    entries: list[dict[str, Any]] = []
    for sdir in discover_skill_dirs(skills_dir):
        skill_md = sdir / "SKILL.md"
        fm: dict[str, Any] = {}
        if skill_md.is_file():
            parsed, _, _ = parse_frontmatter(skill_md.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                fm = parsed
        entries.append(
            {
                "dir": sdir.name,
                "name": fm.get("name") or "",
                "has_skill_md": skill_md.is_file(),
                "references": _count_files(sdir / "references"),
                "scripts": _count_files(sdir / "scripts"),
                "evals": _eval_case_count(sdir),
                "description": str(fm.get("description") or "").strip(),
            }
        )

    renderer.emit(
        {"skills_dir": str(skills_dir), "count": len(entries), "skills": entries},
        headers=["SKILL", "FRONTMATTER_NAME", "REFS", "SCRIPTS", "EVALS", "DESCRIPTION"],
        rows=[
            (
                e["dir"],
                e["name"] or "(missing)",
                e["references"],
                e["scripts"],
                e["evals"],
                e["description"],
            )
            for e in entries
        ],
        empty_message="No skills found.",
        max_col_width=56,
    )
    return 0


def _strip_fenced_code_blocks(text: str) -> str:
    """Replace fenced code block bodies with empty lines so link regex skips code samples."""
    out: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            out.append("")
            continue
        out.append("" if in_fence else line)
    return "\n".join(out)


def _lint_one_skill(sdir: Path, skills_dir: Path) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []

    skill_md = sdir / "SKILL.md"
    if not skill_md.is_file():
        errors.append("missing SKILL.md")
        return {
            "skill": sdir.name,
            "status": "error",
            "errors": errors,
            "warnings": warnings,
        }

    text = skill_md.read_text(encoding="utf-8")
    fm, body, fm_err = parse_frontmatter(text)
    if fm_err:
        errors.append(fm_err)
    elif fm is not None:
        name = fm.get("name")
        if not isinstance(name, str) or not name.strip():
            errors.append("frontmatter missing non-empty 'name'")
        elif name.strip() != sdir.name:
            errors.append(f"frontmatter name {name!r} != directory {sdir.name!r}")

        desc = fm.get("description")
        if not isinstance(desc, str) or not desc.strip():
            errors.append("frontmatter missing non-empty 'description'")

    # Check markdown files (SKILL.md + references/*.md)
    md_files = [skill_md]
    refs_dir = sdir / "references"
    if refs_dir.is_dir():
        md_files.extend(sorted(refs_dir.rglob("*.md")))

    resolved_skills_root = skills_dir.resolve()
    for md_file in md_files:
        rel_md = md_file.relative_to(sdir).as_posix()
        content = md_file.read_text(encoding="utf-8")
        no_code = _strip_fenced_code_blocks(content)

        # Relative markdown links
        for match in _MD_LINK_RE.finditer(no_code):
            raw_target = match.group(1).strip()
            if not raw_target:
                continue
            # Strip optional title part: path "title"
            target = raw_target.split()[0].strip("<>")
            if (
                target.startswith(("http://", "https://", "mailto:", "#", "data:"))
                or "://" in target
            ):
                continue
            path_part = target.split("#", 1)[0].split("?", 1)[0]
            if not path_part:
                continue
            resolved = (md_file.parent / path_part).resolve()
            if not resolved.exists():
                errors.append(f"{rel_md}: broken relative link -> {target}")
            else:
                try:
                    resolved.relative_to(resolved_skills_root)
                except ValueError:
                    errors.append(
                        f"{rel_md}: relative link escapes skills dir -> {target}"
                    )

        # {baseDir} checks
        if "{baseDir}" in content:
            referenced_paths = _BASEDIR_PATH_RE.findall(content)
            missing_paths = [p for p in referenced_paths if not (sdir / p).exists()]
            for missing in missing_paths:
                errors.append(f"{rel_md}: {{baseDir}}/{missing} does not exist")
            if not missing_paths:
                warnings.append(
                    f"{rel_md}: contains unexpanded {{baseDir}} placeholder"
                )

        # Legacy insert_assets reference check
        if _LEGACY_INSERT_ASSETS_RE.search(content):
            warnings.append(
                f"{rel_md}: legacy 'insert_assets' reference (prefer 'record_observations')"
            )

    # evals/cases.json check
    cases_path = sdir / "evals" / "cases.json"
    if not cases_path.is_file():
        warnings.append("missing evals/cases.json")
    else:
        _, eval_errors = validate_eval_cases(cases_path, expected_skill=sdir.name)
        errors.extend(eval_errors)

    status = "error" if errors else ("warn" if warnings else "ok")
    return {
        "skill": sdir.name,
        "status": status,
        "errors": errors,
        "warnings": warnings,
    }


def cmd_skill_lint(args, renderer: OutputRenderer) -> int:
    skills_dir = resolve_skills_dir(args.dir)
    results = [_lint_one_skill(sdir, skills_dir) for sdir in discover_skill_dirs(skills_dir)]
    total_errors = sum(len(r["errors"]) for r in results)
    total_warnings = sum(len(r["warnings"]) for r in results)
    strict = bool(getattr(args, "strict", False))
    passed = total_errors == 0 and (not strict or total_warnings == 0)

    payload = {
        "skills_dir": str(skills_dir),
        "strict": strict,
        "passed": passed,
        "skills_checked": len(results),
        "error_count": total_errors,
        "warning_count": total_warnings,
        "results": results,
    }

    rows = [
        (
            r["skill"],
            r["status"].upper(),
            len(r["errors"]),
            len(r["warnings"]),
            "; ".join(r["errors"] + r["warnings"]) or "ok",
        )
        for r in results
    ]
    renderer.emit(
        payload,
        headers=["SKILL", "STATUS", "ERRORS", "WARNINGS", "DETAILS"],
        rows=rows,
        empty_message="No skills to lint.",
        max_col_width=80,
    )
    return 0 if passed else 1


def cmd_skill_eval(args, renderer: OutputRenderer) -> int:
    skills_dir = resolve_skills_dir(args.dir)
    all_dirs = discover_skill_dirs(skills_dir)
    if args.skill_name:
        if (
            "/" in args.skill_name
            or "\\" in args.skill_name
            or args.skill_name in {".", ".."}
        ):
            raise UsageError(f"Invalid skill name: {args.skill_name!r}")
        skills_root = skills_dir.resolve()
        target = (skills_root / args.skill_name).resolve()
        try:
            rel = target.relative_to(skills_root)
        except ValueError:
            raise UsageError(f"Invalid skill name: {args.skill_name!r}") from None
        if len(rel.parts) != 1 or not target.is_dir():
            raise UsageError(f"Skill not found: {args.skill_name}")
        selected = [target]
    else:
        selected = all_dirs

    summaries: list[dict[str, Any]] = []
    any_failed = False
    for sdir in selected:
        cases_path = sdir / "evals" / "cases.json"
        if not cases_path.is_file():
            any_failed = True
            summaries.append(
                {
                    "skill": sdir.name,
                    "status": "missing",
                    "total": 0,
                    "routing": 0,
                    "execution": 0,
                    "negative": 0,
                    "meets_policy": False,
                    "errors": [],
                }
            )
            continue

        cases, errors = validate_eval_cases(cases_path, expected_skill=sdir.name)
        routing = sum(1 for c in cases if c.get("type") == "routing")
        execution = sum(1 for c in cases if c.get("type") == "execution")
        negative = sum(1 for c in cases if c.get("type") == "negative")
        meets = not errors and routing >= 2 and execution >= 1 and negative >= 1
        if not meets:
            any_failed = True
        status = "invalid" if errors else ("pass" if meets else "incomplete")
        summaries.append(
            {
                "skill": sdir.name,
                "status": status,
                "total": len(cases),
                "routing": routing,
                "execution": execution,
                "negative": negative,
                "meets_policy": meets,
                "errors": errors,
            }
        )

    payload = {
        "skills_dir": str(skills_dir),
        "passed": not any_failed,
        "policy": {"min_routing": 2, "min_execution": 1, "min_negative": 1},
        "skills": summaries,
    }
    renderer.emit(
        payload,
        headers=["SKILL", "STATUS", "TOTAL", "ROUTING>=2", "EXEC>=1", "NEG>=1"],
        rows=[
            (
                s["skill"],
                s["status"].upper(),
                s["total"],
                s["routing"],
                s["execution"],
                s["negative"],
            )
            for s in summaries
        ],
        empty_message="No skills found.",
    )
    return 1 if any_failed else 0
