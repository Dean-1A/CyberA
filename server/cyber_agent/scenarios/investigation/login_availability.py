"""Project-local operator decisions, persisted as ordinary FGS user Hints."""

import json

from sqlalchemy import select

from cyber_agent.persistence import tables as t
from cyber_agent.scenarios.investigation import repository as repo

CREATOR = "operator:login_availability"
NO_ACCOUNT = "operator_no_account"
SKIP_NOTE = (
    "用户已声明本项目没有可用账号，跳过登录并继续匿名验证；"
    "需登录的方向保留为验证缺口。仅用户主动允许重试后再申请登录。"
)


def skip_note(site):
    """A decision without a site (older records, no entry) covers the project."""
    if not site:
        return SKIP_NOTE
    return (
        f"用户已声明站点 {site} 没有可用账号，跳过该站点登录并继续匿名验证；"
        "该站点需登录的方向保留为验证缺口，其它站点照常登录。"
        "仅用户主动允许重试后再申请该站点登录。"
    )


# Test accounts declared at DAST creation; a ``none`` account is never offered.
ACCOUNTS = ("A", "B")
ACCOUNT_MODES = {"none": (), "single": ("A",), "dual": ("A", "B")}


def account_states(mode):
    """Column values for a creation-time account mode."""
    provided = ACCOUNT_MODES[mode]
    return {
        f"account_{name.lower()}_state": "expected" if name in provided else "none"
        for name in ACCOUNTS
    }


def expected_accounts(conn, project_id):
    """Accounts the user said they will provide, in A, B order."""
    P = t.investigation_projects
    row = conn.execute(
        select(P.c.account_a_state, P.c.account_b_state).where(P.c.project_id == project_id)
    ).one_or_none()
    if row is None:
        return []
    return [name for name, state in zip(ACCOUNTS, row, strict=True) if state == "expected"]


def account_missing(account):
    return {
        "status": "unavailable",
        "account": account,
        "pending": False,
        "handed_back": False,
        "retry_requires_operator": False,
        "note": f"本项目创建时未提供账号 {account}，不申请登录；"
        "需要该账号的方向记录为验证缺口，其余方向继续。",
    }


def entry_site(conn, project_id):
    """Origin of the project entry: the site a login request without one is about."""
    from cyber_agent.scenarios.investigation.origin import normalize_origin

    entry = conn.scalar(
        select(t.investigation_dast_entries.c.entry_url).where(
            t.investigation_dast_entries.c.project_id == project_id
        )
    )
    try:
        return normalize_origin(entry) if entry else None
    except ValueError:
        return None


def _decisions(conn, project_id):
    """Recorded decisions, newest first."""
    rows = conn.execute(
        select(t.investigation_hints.c.id, t.investigation_hints.c.content)
        .where(
            t.investigation_hints.c.project_id == project_id,
            t.investigation_hints.c.creator == CREATOR,
        )
        .order_by(t.investigation_hints.c.pk_id.desc())
    )
    for row in rows.mappings():
        try:
            value = json.loads(row["content"])
        except (TypeError, ValueError):
            continue
        if (
            isinstance(value, dict)
            and value.get("kind") == "login_availability"
            and isinstance(value.get("available"), bool)
        ):
            yield row["id"], value


def decision(conn, project_id, site=None):
    """Latest decision covering ``site``; one without a site covers every site."""
    for hint_id, value in _decisions(conn, project_id):
        if value.get("site") in (None, site):
            return {
                "available": value["available"],
                "reason": None if value["available"] else NO_ACCOUNT,
                "decision_hint_id": hint_id,
                "site": value.get("site"),
            }
    return {"available": None, "reason": None, "decision_hint_id": None, "site": None}


def skipped_sites(conn, project_id):
    """Sites the user currently has no account for."""
    decided, skipped = set(), []
    for _, value in _decisions(conn, project_id):
        site = value.get("site")
        if site is None:
            break  # A project-wide decision replaces every older one.
        if site not in decided:
            decided.add(site)
            if not value["available"]:
                skipped.append(site)
    return sorted(skipped)


def record_decision(conn, project_id, available, site=None):
    content = {
        "kind": "login_availability",
        "available": available,
        "reason": None if available else NO_ACCOUNT,
        "note": (
            f"用户已允许重新申请站点 {site} 的登录；仍须验证登录态。"
            if site
            else "用户已允许本项目重新申请登录；仍须验证登录态。"
        )
        if available
        else skip_note(site),
    }
    if site:
        content["site"] = site
    hint = repo.create_hint(
        conn, project_id, json.dumps(content, ensure_ascii=False), CREATOR
    )
    return {
        "available": available,
        "reason": content["reason"],
        "decision_hint_id": hint["id"],
        "site": site,
    }


def unavailable(conn, project_id, site=None):
    current = decision(conn, project_id, site)
    if current["available"] is not False:
        return None
    return {
        **current,
        "status": "unavailable",
        "pending": False,
        "handed_back": False,
        "retry_requires_operator": True,
        "note": skip_note(current["site"]),
    }
