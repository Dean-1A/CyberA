"""Seed a local-only asset-ledger preview dataset into the explicitly selected
local dev DB (see .env CYBER_AGENT_DATABASE_URL; never point this at a shared DB).

Only for previewing the global ledger UI layout locally. Rows use RFC 2606
reserved names (*.example, 192.0.2.0/24) and a fixed preview project prefix so
they cannot be mistaken for real findings. ``--clean`` removes exactly what
``--seed`` wrote. The Docker image build never copies scripts/, so nothing here
ships with a deployment.

Usage:
  .venv/bin/python scripts/local/seed-ledger-preview.py --seed
  .venv/bin/python scripts/local/seed-ledger-preview.py --clean
"""

from __future__ import annotations

import argparse
import hashlib

from sqlalchemy import delete, select, text

from cyber_agent.core.projects.repository import insert_project
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import Database, utc_now

# Project IDs must match ^proj_[a-f0-9]{32}$; derive stable hex IDs per key.
PREVIEW_IDS = {
    "a": "proj_" + hashlib.sha256(b"ledger-preview-a").hexdigest()[:32],
    "b": "proj_" + hashlib.sha256(b"ledger-preview-b").hexdigest()[:32],
}
REALM = "ledger-preview-local"


def digest(*parts: str) -> str:
    return hashlib.sha256(":".join(parts).encode()).hexdigest()


def ensure_project(conn, project_id: str, title: str, origin: str) -> None:
    exists = conn.execute(
        select(t.projects.c.id).where(t.projects.c.id == project_id)
    ).first()
    if exists:
        return
    from cyber_agent.core.projects.models import Project, ProjectStatus

    now = utc_now()
    insert_project(
        conn,
        Project(
            id=project_id,
            project_type="dast",
            title=title,
            status=ProjectStatus.COMPLETED,
            created_at=now,
            updated_at=now,
        ),
    )
    conn.execute(
        text(
            "INSERT INTO investigation_projects "
            "(project_id, origin_description, prompts_json, phase, runtime_version,"
            " frontier_revision, asset_revision, reason_checkpoint_revision,"
            " next_goal_no, next_fact_no, next_intent_no, next_hint_no,"
            " next_subgoal_no, asset_realm) "
            "VALUES (:pid, :origin, '{}', 'awaiting_goal_decision', 1, 1, 1, 1,"
            " 0, 0, 0, 0, 0, :realm)"
        ),
        {"pid": project_id, "origin": origin, "realm": REALM},
    )


# (kind, label, host(None=未归属), identity, project, scope, facts)
API = "api.atlas.example"
PORTAL = "portal.atlas.example"
CDN = "cdn.atlas.example"
ASSETS: list[tuple] = [
    # —— API 接口：主力类型，多主机分布，铺开感来自这里 ——
    *(("endpoint", f"GET /api/content/{path}", API,
       {"method": "GET", "path": f"/api/content/{path}",
        "origin": {"scheme": "https", "host": API, "port": 443}},
       "a", "in_scope", facts)
      for path, facts in [
          ("announcements", 3), ("categories", 1), ("leaderboard", 2),
          ("vuln-configs", 1), ("announcements/detail", 2), ("profile", 1),
      ]),
    ("endpoint", "POST /api/reports", API,
     {"method": "POST", "path": "/api/reports",
      "origin": {"scheme": "https", "host": API, "port": 443}},
     "a", "in_scope", 0),
    ("endpoint", "POST /api/team/teams/1/apply", API,
     {"method": "POST", "path": "/api/team/teams/1/apply",
      "origin": {"scheme": "https", "host": API, "port": 443}},
     "b", "in_scope", 1),
    ("endpoint", "GET /api/user/users/me", API,
     {"method": "GET", "path": "/api/user/users/me",
      "origin": {"scheme": "https", "host": API, "port": 443}},
     "b", "in_scope", 1),
    ("endpoint", "GET /api/points/history", API,
     {"method": "GET", "path": "/api/points/history",
      "origin": {"scheme": "https", "host": API, "port": 443}},
     "b", "in_scope", 0),
    ("endpoint", "GET /auth/callback", PORTAL,
     {"method": "GET", "path": "/auth/callback",
      "origin": {"scheme": "https", "host": PORTAL, "port": 443}},
     "a", "in_scope", 2),
    ("endpoint", "GET /submit", PORTAL,
     {"method": "GET", "path": "/submit",
      "origin": {"scheme": "https", "host": PORTAL, "port": 443}},
     "a", "in_scope", 1),
    ("endpoint", "GET /static/app.js", CDN,
     {"method": "GET", "path": "/static/app.js",
      "origin": {"scheme": "https", "host": CDN, "port": 443}},
     "a", "in_scope", 1),
    ("endpoint", "GET /openapi.json", CDN,
     {"method": "GET", "path": "/openapi.json",
      "origin": {"scheme": "https", "host": CDN, "port": 443}},
     "b", "in_scope", 0),
    # 未归属主机：identity 缺 origin.host，目录归入「未归属主机」
    ("endpoint", "GET /internal/health", None,
     {"method": "GET", "path": "/internal/health"}, "b", "unknown", 0),
    # —— 域名 ——
    ("domain", API, API, {"host": API}, "a", "in_scope", 1),
    ("domain", PORTAL, PORTAL, {"host": PORTAL}, "a", "in_scope", 1),
    ("domain", CDN, CDN, {"host": CDN}, "a", "in_scope", 0),
    ("domain", "atlas.example", "atlas.example", {"host": "atlas.example"},
     "a", "in_scope", 0),
    ("domain", "metrics.atlas.example", "metrics.atlas.example",
     {"host": "metrics.atlas.example"}, "b", "unknown", 0),
    # —— Web 站点 ——
    ("web_origin", f"https://{PORTAL}", PORTAL,
     {"scheme": "https", "host": PORTAL, "port": 443}, "a", "in_scope", 1),
    ("web_origin", f"https://{API}", API,
     {"scheme": "https", "host": API, "port": 443}, "b", "in_scope", 0),
    # —— 服务 / 端口（同主机多端口 → 目录合并为一个子项）——
    ("service", f"{API}:443/tcp", API,
     {"host": API, "port": 443, "transport": "tcp"}, "a", "in_scope", 1),
    ("service", f"{API}:80/tcp", API,
     {"host": API, "port": 80, "transport": "tcp"}, "b", "in_scope", 0),
    ("service", f"{PORTAL}:443/tcp", PORTAL,
     {"host": PORTAL, "port": 443, "transport": "tcp"}, "a", "in_scope", 1),
    # —— IP（TEST-NET，绝无真实目标）——
    ("ip", "192.0.2.18", "192.0.2.18", {"host": "192.0.2.18"},
     "a", "in_scope", 1),
    ("ip", "192.0.2.30", "192.0.2.30", {"host": "192.0.2.30"},
     "b", "unknown", 0),
]

PROJECTS = {
    "a": (PREVIEW_IDS["a"], "本地预览 · 门户与 API 资产盘点",
          "## 授权入口\n本地预览数据，非真实目标。"),
    "b": (PREVIEW_IDS["b"], "本地预览 · API 资产二次复核",
          "## 授权入口\n本地预览数据，非真实目标。"),
}


def seed(database: Database) -> None:
    with database.transaction() as conn:
        for key, (pid, title, origin) in PROJECTS.items():
            ensure_project(conn, pid, title, origin)
        counts = {"asset": 0, "member": 0, "fact": 0, "relation": 0}
        for kind, label, host, identity, proj_key, scope, facts in ASSETS:
            pid = PROJECTS[proj_key][0]
            asset_id = "a_" + digest("preview", label)[:32]
            exists = conn.execute(
                select(t.investigation_assets.c.id)
                .where(t.investigation_assets.c.id == asset_id)
            ).first()
            if not exists:
                conn.execute(
                    t.investigation_assets.insert().values(
                        id=asset_id, namespace="default", realm_id=REALM,
                        kind=kind, identity_version=1,
                        identity_digest=digest("1", label), label=label,
                        identity_json=identity, created_at=utc_now(),
                    )
                )
                counts["asset"] += 1
            member = conn.execute(
                select(t.investigation_project_assets.c.pk_id)
                .where(
                    t.investigation_project_assets.c.project_id == pid,
                    t.investigation_project_assets.c.asset_id == asset_id,
                )
            ).first()
            if not member:
                conn.execute(
                    t.investigation_project_assets.insert().values(
                        project_id=pid, asset_id=asset_id, host_asset_id=asset_id,
                        role="observed", scope_status=scope,
                        first_seen_at=utc_now(), last_seen_at=utc_now(),
                    )
                )
                counts["member"] += 1
            if facts > 0:
                fact_id = "f_" + digest("previewfact", label)[:32]
                if not conn.execute(
                    select(t.investigation_facts.c.id)
                    .where(t.investigation_facts.c.id == fact_id)
                ).first():
                    conn.execute(
                        t.investigation_facts.insert().values(
                            id=fact_id, project_id=pid,
                            claim=f"验证 {label}（本地预览）",
                            evidence="local preview fixture",
                            created_at=utc_now(),
                        )
                    )
                    counts["fact"] += 1
                if not conn.execute(
                    select(t.investigation_fact_assets.c.pk_id)
                    .where(
                        t.investigation_fact_assets.c.project_id == pid,
                        t.investigation_fact_assets.c.fact_id == fact_id,
                        t.investigation_fact_assets.c.asset_id == asset_id,
                    )
                ).first():
                    conn.execute(
                        t.investigation_fact_assets.insert().values(
                            project_id=pid, fact_id=fact_id, asset_id=asset_id,
                        )
                    )
        _seed_relations(conn, counts)
        print(
            f"seeded: {counts['asset']} assets, {counts['member']} memberships, "
            f"{counts['fact']} facts, {counts['relation']} relations "
            f"(projects {list(PROJECTS)})"
        )




def _seed_relations(conn, counts) -> None:
    """按真实 topology 的边方向建关系：domain→EXPOSES→service→HAS_ORIGIN→
    web_origin→HAS_ENDPOINT→endpoint；domain→RESOLVES_TO→ip；
    子域→SUBDOMAIN_OF→根域。"""
    pid = PROJECTS["a"][0]
    ids = {
        row
        for row in conn.execute(
            text("SELECT id FROM investigation_assets WHERE realm_id = :realm"),
            {"realm": REALM},
        ).scalars()
    }
    label_to_id = {}
    for row in conn.execute(
        text(
            "SELECT id, label FROM investigation_assets WHERE realm_id = :realm"
        ),
        {"realm": REALM},
    ):
        label_to_id[row[1]] = row[0]

    def add(src_label: str, dst_label: str, kind: str) -> None:
        src, dst = label_to_id.get(src_label), label_to_id.get(dst_label)
        if not src or not dst or src not in ids or dst not in ids:
            return
        rid = "r_" + digest("rel", src, dst, kind)[:32]
        if conn.execute(
            select(t.investigation_asset_relations.c.pk_id).where(
                t.investigation_asset_relations.c.id == rid
            )
        ).first():
            return
        conn.execute(
            t.investigation_asset_relations.insert().values(
                id=rid, project_id=pid, src_asset_id=src, dst_asset_id=dst,
                kind=kind, basis="identity_v1",
            )
        )
        counts["relation"] += 1

    domain_hosts = {"api.atlas.example": "192.0.2.18",
                    "portal.atlas.example": "192.0.2.30"}
    for domain, ip in domain_hosts.items():
        add(domain, f"{domain}:443/tcp", "EXPOSES")
        add(f"{domain}:443/tcp", f"https://{domain}", "HAS_ORIGIN")
        add(domain, ip, "RESOLVES_TO")
        add(domain, "atlas.example", "SUBDOMAIN_OF")
    for label in [label for label in label_to_id if label.startswith(("GET ", "POST "))]:
        host = _endpoint_host(label)
        if host and host in domain_hosts:
            add(f"https://{host}", label, "HAS_ENDPOINT")
    # cdn 的服务与站点
    add("cdn.atlas.example", "cdn.atlas.example:443/tcp", "EXPOSES")
    add("cdn.atlas.example:443/tcp", "https://cdn.atlas.example", "HAS_ORIGIN")
    add("https://cdn.atlas.example", "GET /static/app.js", "HAS_ENDPOINT")
    add("https://cdn.atlas.example", "GET /openapi.json", "HAS_ENDPOINT")


def _endpoint_host(label: str) -> str | None:
    """endpoint label 是 'METHOD /path'，不含主机——用 ASSETS 表反查。"""
    for kind, lbl, host, *_ in ASSETS:
        if kind == "endpoint" and lbl == label:
            return host
    return None


def clean(database: Database) -> None:
    pids = [pid for pid, _, _ in PROJECTS.values()]
    asset_ids = [
        "a_" + digest("preview", label)[:32]
        for _, label, *_ in ASSETS
    ]
    fact_ids = [
        "f_" + digest("previewfact", label)[:32]
        for _, label, *_ in ASSETS
    ]
    with database.transaction() as conn:
        conn.execute(
            t.investigation_asset_relations.delete().where(
                t.investigation_asset_relations.c.project_id.in_(pids)
            )
        )
        removed = conn.execute(
            t.investigation_fact_assets.delete().where(
                t.investigation_fact_assets.c.project_id.in_(pids)
            )
        ).rowcount
        conn.execute(
            delete(t.investigation_facts).where(
                t.investigation_facts.c.id.in_(fact_ids)
            )
        )
        conn.execute(
            delete(t.investigation_project_assets).where(
                t.investigation_project_assets.c.project_id.in_(pids)
            )
        )
        # 只删无成员引用的预览资产，绝不动真实共享桶资产
        safe_ids = [
            row
            for row in conn.execute(
                text(
                    "SELECT a.id FROM investigation_assets a WHERE a.id IN :ids "
                    "AND NOT EXISTS (SELECT 1 FROM investigation_project_assets m"
                    " WHERE m.asset_id = a.id)"
                ),
                {"ids": tuple(asset_ids)},
            ).scalars()
        ]
        if safe_ids:
            conn.execute(
                delete(t.investigation_assets).where(
                    t.investigation_assets.c.id.in_(safe_ids)
                )
            )
        conn.execute(
            delete(t.investigation_projects).where(
                t.investigation_projects.c.project_id.in_(pids)
            )
        )
        conn.execute(
            delete(t.projects).where(t.projects.c.id.in_(pids))
        )
        print(
            f"cleaned: {removed} fact links, {len(safe_ids)} orphan assets, "
            f"projects {pids}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--seed", action="store_true", help="写入预览数据")
    group.add_argument("--clean", action="store_true", help="删除预览数据")
    args = parser.parse_args()
    import os

    url = os.environ.get("CYBER_AGENT_DATABASE_URL")
    if not url or any(
        marker in url for marker in ("172.", "3316", "pentest")
    ):
        raise SystemExit(
            "拒绝执行：CYBER_AGENT_DATABASE_URL 未设置或指向共享/远端库。"
            "仅允许本机开发库。"
        )
    database = Database(url=url)
    (seed if args.seed else clean)(database)


if __name__ == "__main__":
    main()
