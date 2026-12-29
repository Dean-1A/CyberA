"""Version publication under the caller's project lock; no model calls or wakes."""

from fastapi.encoders import jsonable_encoder
from sqlalchemy import delete, insert, select, update

from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.tables import investigation_digest_heads as heads
from cyber_agent.persistence.tables import investigation_digest_versions as versions
from cyber_agent.scenarios.investigation import repository as repo


def publish(conn, project_id, goal_id, projection):
    """Persist the cold cards of an already computed projection.

    The caller computed `projection` from the detail it read under the project
    lock and commits the versions and pointers together; nothing is recomputed
    here. Heads of branches that are no longer cold are removed.
    """
    repo.scope(conn, project_id, lock=True)
    keys = [card["branch_key"] for card in projection["cold_cards"]]
    stale = delete(heads).where(
        heads.c.project_id == project_id, heads.c.goal_id == goal_id
    )
    if keys:
        stale = stale.where(heads.c.branch_key.not_in(keys))
    conn.execute(stale)
    for card in projection["cold_cards"]:
        where = (
            heads.c.project_id == project_id,
            heads.c.goal_id == goal_id,
            heads.c.branch_key == card["branch_key"],
        )
        # version_id already covers project, Goal, branch, schema version and
        # manifest, so an identical version is simply already published.
        existing = conn.execute(
            select(versions.c.version_id).where(
                versions.c.project_id == project_id,
                versions.c.version_id == card["version_id"],
            )
        ).scalar_one_or_none()
        if existing is None:
            conn.execute(
                insert(versions).values(
                    version_id=card["version_id"],
                    project_id=project_id,
                    goal_id=goal_id,
                    branch_key=card["branch_key"],
                    schema_version=projection["schema_version"],
                    body_json=jsonable_encoder(
                        {
                            key: value
                            for key, value in card.items()
                            if key != "source_manifest"
                        }
                    ),
                    source_manifest_json=jsonable_encoder(card["source_manifest"]),
                    created_at=utc_now(),
                )
            )
        # A head is written only after its version row exists in this transaction.
        if (
            conn.execute(select(heads.c.version_id).where(*where)).scalar_one_or_none()
            is None
        ):
            conn.execute(
                insert(heads).values(
                    project_id=project_id,
                    goal_id=goal_id,
                    branch_key=card["branch_key"],
                    version_id=card["version_id"],
                )
            )
        else:
            conn.execute(
                update(heads).where(*where).values(version_id=card["version_id"])
            )


def read_version(conn, project_id, goal_id, version_id):
    row = (
        conn.execute(
            select(versions).where(
                versions.c.project_id == project_id,
                versions.c.goal_id == goal_id,
                versions.c.version_id == version_id,
            )
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise repo.SolvingNotFound("Digest version is outside this project/Goal")
    return repo.public_row(dict(row))


def member_slice(
    conn, project_id, goal_id, version_id, kind, node_id, *, offset=0, limit=4096
):
    """Historical fragments are immutable; current state is separately labelled.

    The manifest promises minimal generation input, not a historical copy of
    complete traffic/evidence. Hashes detect changes to unavailable old bodies.
    """
    from cyber_agent.scenarios.investigation.fgs.context import (
        READ_BYTES,
        encode,
        nbytes,
        source_signature,
    )

    version = read_version(conn, project_id, goal_id, version_id)
    collection = version["source_manifest"].get(
        {"step": "steps", "fact": "facts"}.get(kind, ""), []
    )
    if kind == "step":
        collection = [*collection, *version["source_manifest"].get("anchors", [])]
    member = next((m for m in collection if m["id"] == node_id), None)
    if member is None:
        raise repo.SolvingNotFound("Node is not a member of this digest version")
    from cyber_agent.scenarios.investigation.fgs.context import scoped

    _, _, steps, facts = scoped(repo.detail(conn, project_id), goal_id)
    current = next(
        (row for row in (steps if kind == "step" else facts) if row["id"] == node_id),
        None,
    )
    text = encode(
        {
            "historical_digest": {key: version[key] for key in (
                "version_id", "goal_id", "branch_key", "schema_version",
                "created_at", "body", "source_manifest",
            )},
            "historical_member": member,
            "historical_detail_level": "generation_fragment_and_content_hash",
            "current_state": {
                "visible": current is not None,
                "changed": current is None
                or source_signature(current) != member["signature"],
                "withdrawn_at": current.get("withdrawn_at") if current else None,
            },
        }
    )
    content = text[offset : offset + limit]
    result = {
        "kind": kind,
        "id": node_id,
        "digest_version_id": version_id,
        "format": "json",
        "offset": offset,
        "total_chars": len(text),
        "content": content,
        "next_offset": None,
    }
    while nbytes(result) > READ_BYTES - 128:
        content = content[:len(content) // 2]
        result["content"] = content
    end = offset + len(content)
    result["next_offset"] = end if end < len(text) else None
    return result
