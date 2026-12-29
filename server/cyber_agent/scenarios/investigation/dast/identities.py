"""Identities the operator published, as references only: never credentials.

The browser service keeps the captured state; the Server remembers that an account has a
published identity, so Decide does not plan HTTP Steps on one that is missing.
"""

from sqlalchemy import insert, select, update

from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.scenarios.investigation.login_availability import expected_accounts

T = t.investigation_dast_identities


def record(conn, project_id, account, site, receipt):
    """Remember the browser service's publication receipt per (project, account, site); a malformed one is ignored."""
    version = receipt.get("version") if isinstance(receipt, dict) else None
    if not isinstance(version, str) or not 0 < len(version) <= 64:
        return
    values = {
        "published_version": version,
        "http_portable": receipt.get("http_portable") is True,
        "browser_portable": receipt.get("browser_portable") is True,
        "published_at": utc_now(),
    }
    where = (T.c.project_id == project_id) & (T.c.account == account) & (T.c.site == site)
    if conn.scalar(select(T.c.pk_id).where(where)) is None:
        conn.execute(insert(T).values(project_id=project_id, account=account, site=site, **values))
    else:
        conn.execute(update(T).where(where).values(**values))


def published_sites(conn, project_id, accounts=None) -> list[str]:
    """Distinct sites with a published identity for this project (filtered by accounts when given)."""
    query = select(T.c.site).where(T.c.project_id == project_id).order_by(T.c.pk_id)
    if accounts is not None:
        if not accounts:
            return []
        query = query.where(T.c.account.in_(list(accounts)))
    seen: list[str] = []
    for site in conn.scalars(query):
        if site and site not in seen:
            seen.append(site)
    return seen


def _format_use(row) -> str:
    return (
        "可经网关注入"
        if row.http_portable
        else "仅隔离浏览器"
        if row.browser_portable
        else "仅原活页面"
    )


def summary(conn, project_id):
    """One line for Decide, or None for a project without accounts."""
    accounts = expected_accounts(conn, project_id)
    if not accounts:
        return None
    by_account: dict[str, list] = {account: [] for account in accounts}
    for row in conn.execute(
        select(T).where(T.c.project_id == project_id).order_by(T.c.pk_id)
    ).all():
        if row.account in by_account:
            by_account[row.account].append(row)
    parts = []
    for account in accounts:
        acct_rows = by_account.get(account) or []
        if not acct_rows:
            parts.append(f"{account} 未发布")
            continue
        rendered = "、".join(
            f"{row.site} {row.published_at:%Y-%m-%d %H:%M} UTC 发布（{_format_use(row)}）"
            for row in acct_rows
        )
        parts.append(f"{account} {rendered}")
    return "；".join(parts)
