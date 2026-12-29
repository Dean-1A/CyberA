"""Exports read the same scenario aggregate as the UI and Run prompts."""

import yaml
from fastapi.encoders import jsonable_encoder

from cyber_agent.core.projects.repository import get_project
from cyber_agent.scenarios.investigation.repository import detail


def project_document(conn, project_id):
    project = get_project(conn, project_id)
    data = detail(conn, project_id)
    data.pop("workspace_url", None)  # Provisioning URLs are not Agent/report context.
    return jsonable_encoder({"project": project.model_dump(), **data})


def export_yaml(conn, project_id):
    return yaml.safe_dump(
        project_document(conn, project_id), allow_unicode=True, sort_keys=False
    )


def export_report(conn, project_id):
    data = project_document(conn, project_id)
    lines = [
        f"# {data['project']['title']}",
        "",
        f"**Origin:** {data['origin']['description']}",
        "",
        "## Goals",
        "",
    ]
    for goal in data["goals"]:
        lines.append(
            f"- [{'x' if goal['status'] == 'achieved' else ' '}] `{goal['id']}` {goal['description']} ({goal['status']})"
        )
    lines += ["", f"## Facts ({len(data['facts'])})", ""]
    for fact in data["facts"]:
        lines += [
            f"### `{fact['id']}` {fact['claim']}",
            "",
            fact.get("evidence") or "",
            "",
        ]
    return "\n".join(lines).rstrip() + "\n"


def export_timeline(conn, project_id):
    data = project_document(conn, project_id)
    project = data["project"]
    events = [
        (
            project["created_at"],
            "",
            f"PROJECT CREATED\n  origin: {data['origin']['description']}",
        )
    ]
    for hint in data["hints"]:
        events.append(
            (
                hint["created_at"],
                hint["id"],
                f"HINT by {hint['creator']}\n  {hint['content']}",
            )
        )
    for intent in data["intents"]:
        events.append(
            (
                intent["created_at"],
                intent["id"],
                f"INTENT DECLARED {intent['id']}\n  {intent['description']}",
            )
        )
        if intent["concluded_at"]:
            label = "GOAL ACHIEVED" if intent["to"] == "goal" else "INTENT CONCLUDED"
            product = intent.get("product")
            produced = (
                f"覆盖台账（{product['count']} 条）" if product and product["kind"] == "coverage"
                else intent["to"]
            )
            events.append(
                (
                    intent["concluded_at"],
                    intent["id"],
                    f"{label} {intent['id']}\n  from: {', '.join(intent['from_facts'])}\n  produced: {produced}",
                )
            )
    return (
        "\n\n".join(
            f"[{timestamp}] {message}" for timestamp, _, message in sorted(events)
        )
        + "\n"
    )
