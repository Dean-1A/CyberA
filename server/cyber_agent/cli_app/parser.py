"""Unified argparse command tree and dispatcher for `cyber-agent`."""

from __future__ import annotations

import argparse
import math
import os
import sys
from collections.abc import Callable, Sequence
from typing import Any

import httpx
from dotenv import load_dotenv

from cyber_agent.cli_app.client import (
    DEFAULT_ADMIN_TOKEN_ENV,
    DEFAULT_SERVER_URL,
    DEFAULT_TIMEOUT,
    ApiClient,
)
from cyber_agent.cli_app.commands import (
    asset as asset_cmd,
)
from cyber_agent.cli_app.commands import (
    finding as finding_cmd,
)
from cyber_agent.cli_app.commands import (
    graph as graph_cmd,
)
from cyber_agent.cli_app.commands import (
    hitl as hitl_cmd,
)
from cyber_agent.cli_app.commands import (
    model as model_cmd,
)
from cyber_agent.cli_app.commands import (
    project as project_cmd,
)
from cyber_agent.cli_app.commands import (
    report as report_cmd,
)
from cyber_agent.cli_app.commands import (
    serve as serve_cmd,
)
from cyber_agent.cli_app.commands import (
    skill as skill_cmd,
)
from cyber_agent.cli_app.commands import (
    traffic as traffic_cmd,
)
from cyber_agent.cli_app.commands import (
    watch as watch_cmd,
)
from cyber_agent.cli_app.errors import CliError, UsageError
from cyber_agent.cli_app.output import OutputMode, OutputRenderer

_SERVER_URL_HELP = f"CyberA Server URL (default: CYBER_AGENT_URL or {DEFAULT_SERVER_URL})"


def _common_parent(*, include_url: bool = True) -> argparse.ArgumentParser:
    parent = argparse.ArgumentParser(add_help=False)
    if include_url:
        parent.add_argument(
            "--url",
            "--server-url",
            dest="server_url",
            default=argparse.SUPPRESS,
            help=_SERVER_URL_HELP,
        )
    else:
        parent.add_argument(
            "--server-url",
            dest="server_url",
            default=argparse.SUPPRESS,
            help=_SERVER_URL_HELP,
        )
    parent.add_argument(
        "--dispatcher-url",
        dest="dispatcher_url",
        default=argparse.SUPPRESS,
        help="Optional Dispatcher base URL (default: CYBER_AGENT_DISPATCHER_URL)",
    )
    parent.add_argument(
        "--admin-token-env",
        dest="admin_token_env",
        default=argparse.SUPPRESS,
        help=f"Environment variable holding the admin bearer token (default: {DEFAULT_ADMIN_TOKEN_ENV})",
    )
    parent.add_argument(
        "--timeout",
        type=float,
        default=argparse.SUPPRESS,
        help=f"HTTP request timeout in seconds (default: {DEFAULT_TIMEOUT:g})",
    )
    parent.add_argument(
        "--json",
        dest="output_json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable JSON output",
    )
    parent.add_argument(
        "--yaml",
        dest="output_yaml",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable YAML output",
    )
    return parent


def build_parser() -> argparse.ArgumentParser:
    common = _common_parent(include_url=True)
    common_no_url = _common_parent(include_url=False)

    parser = argparse.ArgumentParser(
        prog="cyber-agent",
        description="CyberA CLI control plane & server entrypoint",
    )
    parser.add_argument(
        "--url",
        "--server-url",
        dest="server_url",
        default=None,
        help=_SERVER_URL_HELP,
    )
    parser.add_argument(
        "--dispatcher-url",
        dest="dispatcher_url",
        default=None,
        help="Optional Dispatcher base URL (default: CYBER_AGENT_DISPATCHER_URL)",
    )
    parser.add_argument(
        "--admin-token-env",
        dest="admin_token_env",
        default=DEFAULT_ADMIN_TOKEN_ENV,
        help=f"Environment variable holding the admin bearer token (default: {DEFAULT_ADMIN_TOKEN_ENV})",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"HTTP request timeout in seconds (default: {DEFAULT_TIMEOUT:g})",
    )
    parser.add_argument(
        "--json",
        dest="output_json",
        action="store_true",
        default=False,
        help="Emit machine-readable JSON output",
    )
    parser.add_argument(
        "--yaml",
        dest="output_yaml",
        action="store_true",
        default=False,
        help="Emit machine-readable YAML output",
    )

    commands = parser.add_subparsers(dest="command", required=True)

    # 1. serve (100% backwards-compatible)
    p_serve = commands.add_parser(
        "serve", help="run the MySQL-backed CyberA Server"
    )
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.set_defaults(_mode="serve")

    # 2. service
    p_service = commands.add_parser(
        "service",
        parents=[common],
        help="manage local server scripts or docker compose stack",
    )
    p_service.add_argument(
        "service_action",
        choices=["start", "stop", "status", "up", "down"],
        help="lifecycle action",
    )
    p_service.set_defaults(_mode="local", _handler=serve_cmd.cmd_service)

    # 3. doctor
    p_doctor = commands.add_parser(
        "doctor",
        parents=[common],
        help="check Server, Dispatcher, runtime profiles, admin status, and local env",
    )
    p_doctor.add_argument(
        "--deep",
        action="store_true",
        default=False,
        help="run deeper model directory and binding-fault checks",
    )
    p_doctor.set_defaults(_mode="doctor")

    # 4. project
    p_project = commands.add_parser(
        "project", help="manage DAST projects, lifecycle, settings, capabilities, and policy"
    )
    project_sub = p_project.add_subparsers(dest="project_command", required=True)

    p_proj_list = project_sub.add_parser(
        "list", parents=[common], help="list projects"
    )
    p_proj_list.add_argument("--status", default=None)
    p_proj_list.add_argument("--q", default=None, help="search query")
    p_proj_list.add_argument("--limit", type=int, default=50)
    p_proj_list.add_argument("--offset", type=int, default=0)
    p_proj_list.set_defaults(_handler=project_cmd.cmd_project_list)

    p_proj_create = project_sub.add_parser(
        "create",
        parents=[common_no_url],
        help="create a new DAST project (with optional ZIP material and policy)",
    )
    p_proj_create.add_argument("--title", required=True, help="project title")
    p_proj_create.add_argument(
        "--url", dest="target_url", required=True, help="authorized entry HTTP(S) URL"
    )
    p_proj_create.add_argument("--scope-note", default=None)
    p_proj_create.add_argument(
        "--account",
        choices=["none", "single", "dual"],
        default="none",
        help="account login mode (default: none)",
    )
    p_proj_create.add_argument("--hint", default=None, help="optional initial hint")
    p_proj_create.add_argument(
        "--material", default=None, help="optional ZIP archive path to upload"
    )
    p_proj_create.add_argument(
        "--pacing",
        choices=["off", "quiet", "balanced"],
        default="off",
        help="egress pacing preset (default: off)",
    )
    p_proj_create.add_argument(
        "--attended", action="store_true", default=False, help="enable operator ask_operator"
    )
    p_proj_create.add_argument(
        "--quiet-mode",
        action="store_true",
        default=False,
        help="enable Decide quiet mode",
    )
    p_proj_create.add_argument("--runtime-profile", default=None)
    p_proj_create.add_argument(
        "--policy", default=None, help="JSON/YAML policy file to apply after creation"
    )
    p_proj_create.set_defaults(_handler=project_cmd.cmd_project_create)

    p_proj_get = project_sub.add_parser("get", parents=[common], help="show project detail")
    p_proj_get.add_argument("pid", help="project ID")
    p_proj_get.set_defaults(_handler=project_cmd.cmd_project_get)

    p_proj_rename = project_sub.add_parser("rename", parents=[common], help="rename a project")
    p_proj_rename.add_argument("pid", help="project ID")
    p_proj_rename.add_argument("--title", required=True, help="new project title")
    p_proj_rename.set_defaults(_handler=project_cmd.cmd_project_rename)

    p_proj_pause = project_sub.add_parser("pause", parents=[common], help="pause a project")
    p_proj_pause.add_argument("pid", help="project ID")
    p_proj_pause.set_defaults(
        _handler=lambda a, c, r: project_cmd.cmd_project_status(
            a, c, r, target_status="paused"
        )
    )

    p_proj_resume = project_sub.add_parser("resume", parents=[common], help="resume a project")
    p_proj_resume.add_argument("pid", help="project ID")
    p_proj_resume.set_defaults(
        _handler=lambda a, c, r: project_cmd.cmd_project_status(
            a, c, r, target_status="active"
        )
    )

    p_proj_recover = project_sub.add_parser(
        "recover", parents=[common], help="recover project from model failure"
    )
    p_proj_recover.add_argument("pid", help="project ID")
    p_proj_recover.set_defaults(_handler=project_cmd.cmd_project_recover)

    p_proj_finalize = project_sub.add_parser(
        "finalize", parents=[common], help="finalize project investigation"
    )
    p_proj_finalize.add_argument("pid", help="project ID")
    p_proj_finalize.set_defaults(_handler=project_cmd.cmd_project_finalize)

    p_proj_reopen = project_sub.add_parser(
        "reopen", parents=[common], help="reopen a finalized project with new fact evidence"
    )
    p_proj_reopen.add_argument("pid", help="project ID")
    p_proj_reopen.add_argument("--claim", required=True)
    p_proj_reopen.add_argument("--evidence", required=True)
    p_proj_reopen.add_argument("--creator", default="operator")
    p_proj_reopen.set_defaults(_handler=project_cmd.cmd_project_reopen)

    p_proj_delete = project_sub.add_parser(
        "delete", parents=[common], help="delete a project"
    )
    p_proj_delete.add_argument("pid", help="project ID")
    p_proj_delete.add_argument(
        "--yes", action="store_true", default=False, help="confirm deletion without prompt"
    )
    p_proj_delete.set_defaults(_handler=project_cmd.cmd_project_delete)

    # project settings
    p_proj_settings = project_sub.add_parser("settings", help="read or update project settings")
    proj_settings_sub = p_proj_settings.add_subparsers(
        dest="settings_action", required=True
    )
    p_ps_get = proj_settings_sub.add_parser("get", parents=[common], help="get project settings")
    p_ps_get.add_argument("pid")
    p_ps_get.set_defaults(_handler=project_cmd.cmd_project_settings_get)

    p_ps_set = proj_settings_sub.add_parser("set", parents=[common], help="update project settings")
    p_ps_set.add_argument("pid")
    p_ps_set.add_argument("--attended", default=None, help="true|false")
    p_ps_set.add_argument("--quiet-mode", default=None, help="true|false")
    p_ps_set.add_argument("--pacing", choices=["off", "quiet", "balanced"], default=None)
    p_ps_set.set_defaults(_handler=project_cmd.cmd_project_settings_set)

    # project capabilities
    p_proj_caps = project_sub.add_parser(
        "capabilities", help="read or toggle project capability feature flags"
    )
    proj_caps_sub = p_proj_caps.add_subparsers(dest="caps_action", required=True)
    p_pc_get = proj_caps_sub.add_parser("get", parents=[common], help="get capability flags")
    p_pc_get.add_argument("pid")
    p_pc_get.set_defaults(_handler=project_cmd.cmd_project_capabilities_get)

    p_pc_set = proj_caps_sub.add_parser("set", parents=[common], help="set capability flags")
    p_pc_set.add_argument("pid")
    p_pc_set.add_argument("flags", nargs="+", metavar="KEY=VALUE")
    p_pc_set.set_defaults(_handler=project_cmd.cmd_project_capabilities_set)

    # project policy
    p_proj_policy = project_sub.add_parser("policy", help="read or apply project policy")
    proj_policy_sub = p_proj_policy.add_subparsers(dest="policy_action", required=True)
    p_pp_get = proj_policy_sub.add_parser("get", parents=[common], help="get project policy")
    p_pp_get.add_argument("pid")
    p_pp_get.set_defaults(_handler=project_cmd.cmd_project_policy_get)

    p_pp_apply = proj_policy_sub.add_parser(
        "apply", parents=[common], help="apply project policy from JSON/YAML file"
    )
    p_pp_apply.add_argument("pid")
    p_pp_apply.add_argument("-f", "--file", required=True, help="JSON/YAML policy file")
    p_pp_apply.set_defaults(_handler=project_cmd.cmd_project_policy_apply)

    # 5. watch
    p_watch = commands.add_parser(
        "watch",
        parents=[common],
        help="watch project progress, HITL queues, and tail run events",
    )
    p_watch.add_argument("pid", help="project ID")
    p_watch.add_argument(
        "--follow", "-f", action="store_true", default=False, help="poll until terminal state"
    )
    p_watch.add_argument("--run", default=None, help="specific run_id to tail")
    p_watch.add_argument(
        "--interval", type=float, default=2.0, help="polling interval in seconds (default: 2.0)"
    )
    p_watch.set_defaults(_handler=watch_cmd.cmd_watch)

    # 6. graph
    p_graph = commands.add_parser(
        "graph",
        help="inspect Fact-Goal-Step state, primitives, hypotheses, signals, OOB, and telemetry",
    )
    graph_sub = p_graph.add_subparsers(dest="graph_command", required=True)

    p_g_show = graph_sub.add_parser("show", parents=[common], help="show project graph summary")
    p_g_show.add_argument("pid")
    p_g_show.add_argument("--heat", action="store_true", default=False)
    p_g_show.set_defaults(_handler=graph_cmd.cmd_graph_show)

    p_g_export = graph_sub.add_parser("export", parents=[common], help="export graph artifact")
    p_g_export.add_argument("pid")
    p_g_export.add_argument(
        "--format", choices=["yaml", "timeline", "report"], default="yaml"
    )
    p_g_export.add_argument("-o", "--output", default=None, help="output file path")
    p_g_export.set_defaults(_handler=graph_cmd.cmd_graph_export)

    # graph hint
    p_g_hint = graph_sub.add_parser("hint", help="list or add project hints")
    g_hint_sub = p_g_hint.add_subparsers(dest="hint_action", required=True)
    p_gh_list = g_hint_sub.add_parser("list", parents=[common], help="list hints")
    p_gh_list.add_argument("pid")
    p_gh_list.set_defaults(_handler=graph_cmd.cmd_graph_hint_list)

    p_gh_add = g_hint_sub.add_parser("add", parents=[common], help="add a hint")
    p_gh_add.add_argument("pid")
    p_gh_add.add_argument("content")
    p_gh_add.add_argument("--creator", default="operator")
    p_gh_add.set_defaults(_handler=graph_cmd.cmd_graph_hint_add)

    # graph goal
    p_g_goal = graph_sub.add_parser("goal", help="list or create investigation goals")
    g_goal_sub = p_g_goal.add_subparsers(dest="goal_action", required=True)
    p_gg_list = g_goal_sub.add_parser("list", parents=[common], help="list goals")
    p_gg_list.add_argument("pid")
    p_gg_list.set_defaults(_handler=graph_cmd.cmd_graph_goal_list)

    p_gg_create = g_goal_sub.add_parser("create", parents=[common], help="create a goal")
    p_gg_create.add_argument("pid")
    p_gg_create.add_argument("--description", required=True)
    p_gg_create.add_argument("--seed-fact", action="append", default=[])
    p_gg_create.set_defaults(_handler=graph_cmd.cmd_graph_goal_create)

    # graph step
    p_g_step = graph_sub.add_parser("step", help="list steps or inspect frozen run input")
    g_step_sub = p_g_step.add_subparsers(dest="step_action", required=True)
    p_gs_list = g_step_sub.add_parser("list", parents=[common], help="list steps/intents")
    p_gs_list.add_argument("pid")
    p_gs_list.set_defaults(_handler=graph_cmd.cmd_graph_step_list)

    p_gs_input = g_step_sub.add_parser(
        "input", parents=[common], help="inspect persisted run start input"
    )
    p_gs_input.add_argument("pid")
    p_gs_input.add_argument("run_id")
    p_gs_input.set_defaults(_handler=graph_cmd.cmd_graph_step_input)

    # graph primitive / hypothesis / signal / harness / oob / review-queue / telemetry
    p_g_prim = graph_sub.add_parser("primitive", help="attack primitives")
    g_prim_sub = p_g_prim.add_subparsers(dest="prim_action", required=True)
    p_gp_list = g_prim_sub.add_parser("list", parents=[common], help="list primitives")
    p_gp_list.add_argument("pid")
    p_gp_list.add_argument("--kind", default=None)
    p_gp_list.set_defaults(_handler=graph_cmd.cmd_graph_primitive_list)

    p_g_hyp = graph_sub.add_parser("hypothesis", help="hypothesis tree")
    g_hyp_sub = p_g_hyp.add_subparsers(dest="hyp_action", required=True)
    p_ghyp_list = g_hyp_sub.add_parser("list", parents=[common], help="list hypotheses")
    p_ghyp_list.add_argument("pid")
    p_ghyp_list.add_argument("--goal", default=None)
    p_ghyp_list.set_defaults(_handler=graph_cmd.cmd_graph_hypothesis_list)

    p_g_sig = graph_sub.add_parser("signal", help="passive signals")
    g_sig_sub = p_g_sig.add_subparsers(dest="sig_action", required=True)
    p_gsig_list = g_sig_sub.add_parser("list", parents=[common], help="list passive signals")
    p_gsig_list.add_argument("pid")
    p_gsig_list.add_argument("--asset", default=None)
    p_gsig_list.set_defaults(_handler=graph_cmd.cmd_graph_signal_list)

    p_g_har = graph_sub.add_parser("harness", help="shared harnesses")
    g_har_sub = p_g_har.add_subparsers(dest="har_action", required=True)
    p_ghar_list = g_har_sub.add_parser("list", parents=[common], help="list harnesses")
    p_ghar_list.add_argument("pid")
    p_ghar_list.set_defaults(_handler=graph_cmd.cmd_graph_harness_list)

    p_g_oob = graph_sub.add_parser("oob", help="OOB callback probes")
    g_oob_sub = p_g_oob.add_subparsers(dest="oob_action", required=True)
    p_goob_list = g_oob_sub.add_parser("list", parents=[common], help="list OOB probes")
    p_goob_list.add_argument("pid")
    p_goob_list.set_defaults(_handler=graph_cmd.cmd_graph_oob_list)

    p_g_rq = graph_sub.add_parser("review-queue", help="fact-correction review queue")
    g_rq_sub = p_g_rq.add_subparsers(dest="rq_action", required=True)
    p_grq_list = g_rq_sub.add_parser("list", parents=[common], help="list review queue")
    p_grq_list.add_argument("pid")
    p_grq_list.add_argument("--status", default=None)
    p_grq_list.set_defaults(_handler=graph_cmd.cmd_graph_review_queue_list)

    p_grq_resolve = g_rq_sub.add_parser(
        "resolve", parents=[common], help="resolve a review queue item"
    )
    p_grq_resolve.add_argument("pid")
    p_grq_resolve.add_argument("item_id")
    p_grq_resolve.add_argument(
        "--status", choices=["reviewed", "dismissed", "resolved"], required=True
    )
    p_grq_resolve.add_argument("--reviewer", default="operator")
    p_grq_resolve.set_defaults(_handler=graph_cmd.cmd_graph_review_queue_resolve)

    p_g_tel = graph_sub.add_parser(
        "telemetry", parents=[common], help="show project runtime telemetry and budget"
    )
    p_g_tel.add_argument("pid")
    p_g_tel.set_defaults(_handler=graph_cmd.cmd_graph_telemetry)

    # 7. asset
    p_asset = commands.add_parser(
        "asset", help="inspect project assets, coverage, scopes, ledger, and intercept rules"
    )
    asset_sub = p_asset.add_subparsers(dest="asset_command", required=True)

    p_a_list = asset_sub.add_parser("list", parents=[common], help="list project assets")
    p_a_list.add_argument("pid")
    p_a_list.add_argument("--scope", choices=["in_scope", "out_of_scope", "unknown"], default=None)
    p_a_list.add_argument("--kind", default=None)
    p_a_list.add_argument("--q", default=None)
    p_a_list.add_argument("--limit", type=int, default=50)
    p_a_list.set_defaults(_handler=asset_cmd.cmd_asset_list)

    p_a_cov = asset_sub.add_parser("coverage", parents=[common], help="show asset coverage")
    p_a_cov.add_argument("pid")
    p_a_cov.add_argument("--gaps", action="store_true", default=False)
    p_a_cov.set_defaults(_handler=asset_cmd.cmd_asset_coverage)

    p_a_scope = asset_sub.add_parser("scope", help="override asset scope")
    a_scope_sub = p_a_scope.add_subparsers(dest="scope_action", required=True)
    p_as_set = a_scope_sub.add_parser("set", parents=[common], help="set asset scope status")
    p_as_set.add_argument("pid")
    p_as_set.add_argument("asset_id")
    p_as_set.add_argument("status", choices=["in_scope", "out_of_scope", "unknown"])
    p_as_set.add_argument("--reason", required=True)
    p_as_set.set_defaults(_handler=asset_cmd.cmd_asset_scope_set)

    p_a_ledger = asset_sub.add_parser(
        "ledger", parents=[common], help="show global or bucket asset ledger"
    )
    p_a_ledger.add_argument("--realm", default=None)
    p_a_ledger.add_argument("--project-id", default=None)
    p_a_ledger.set_defaults(_handler=asset_cmd.cmd_asset_ledger)

    p_a_int = asset_sub.add_parser("intercept", help="manage namespace intercept rules")
    a_int_sub = p_a_int.add_subparsers(dest="intercept_action", required=True)
    p_ai_list = a_int_sub.add_parser("list", parents=[common], help="list intercept rules")
    p_ai_list.set_defaults(_handler=asset_cmd.cmd_asset_intercept_list)

    p_ai_set = a_int_sub.add_parser("set", parents=[common], help="upsert intercept rule")
    p_ai_set.add_argument("--kind", choices=["domain_suffix", "cidr"], required=True)
    p_ai_set.add_argument("--value", required=True)
    p_ai_set.add_argument("--action", choices=["block", "allow"], required=True)
    p_ai_set.add_argument("--note", default=None)
    p_ai_set.set_defaults(_handler=asset_cmd.cmd_asset_intercept_set)

    # 8. finding
    p_finding = commands.add_parser(
        "finding", help="inspect, review, retest, and export security findings"
    )
    finding_sub = p_finding.add_subparsers(dest="finding_command", required=True)

    p_f_list = finding_sub.add_parser("list", parents=[common], help="list findings")
    p_f_list.add_argument("pid")
    p_f_list.add_argument("--severity", default=None)
    p_f_list.add_argument("--q", default=None)
    p_f_list.set_defaults(_handler=finding_cmd.cmd_finding_list)

    p_f_show = finding_sub.add_parser("show", parents=[common], help="show finding detail")
    p_f_show.add_argument("pid")
    p_f_show.add_argument("fid", type=int)
    p_f_show.set_defaults(_handler=finding_cmd.cmd_finding_show)

    p_f_review = finding_sub.add_parser(
        "review", parents=[common], help="record human review decision"
    )
    p_f_review.add_argument("pid")
    p_f_review.add_argument("fid", type=int)
    p_f_review.add_argument(
        "--status",
        choices=["confirmed", "rejected", "needs_more_evidence", "pending"],
        required=True,
    )
    p_f_review.add_argument("--note", default="")
    p_f_review.add_argument("--reviewer", default="operator")
    p_f_review.add_argument("--mark-viewed", action="store_true", default=False)
    p_f_review.set_defaults(_handler=finding_cmd.cmd_finding_review)

    p_f_retest = finding_sub.add_parser(
        "retest", parents=[common], help="record finding retest status"
    )
    p_f_retest.add_argument("pid")
    p_f_retest.add_argument("fid", type=int)
    p_f_retest.add_argument(
        "--status", choices=["resolved", "still_present", "inconclusive"], required=True
    )
    p_f_retest.add_argument("--note", default="")
    p_f_retest.add_argument("--run-id", default=None)
    p_f_retest.add_argument("--by", default="operator")
    p_f_retest.set_defaults(_handler=finding_cmd.cmd_finding_retest)

    p_f_export = finding_sub.add_parser(
        "export", parents=[common], help="export finding markdown report"
    )
    p_f_export.add_argument("pid")
    p_f_export.add_argument("fid", type=int)
    p_f_export.add_argument("-o", "--output", default=None)
    p_f_export.set_defaults(_handler=finding_cmd.cmd_finding_export)

    # 9. traffic
    p_traffic = commands.add_parser(
        "traffic", help="search and inspect recorded project HTTP traffic"
    )
    traffic_sub = p_traffic.add_subparsers(dest="traffic_command", required=True)

    p_t_search = traffic_sub.add_parser("search", parents=[common], help="search traffic")
    p_t_search.add_argument("pid")
    p_t_search.add_argument("--host", default=None)
    p_t_search.add_argument("--method", default=None)
    p_t_search.add_argument("--path", default=None, help="path/URL substring")
    p_t_search.add_argument("--status-min", type=int, default=None)
    p_t_search.add_argument("--status-max", type=int, default=None)
    p_t_search.add_argument("--identity", default=None)
    p_t_search.add_argument("--limit", type=int, default=50)
    p_t_search.add_argument("--offset", type=int, default=0)
    p_t_search.set_defaults(_handler=traffic_cmd.cmd_traffic_search)

    p_t_get = traffic_sub.add_parser("get", parents=[common], help="inspect one exchange")
    p_t_get.add_argument("pid")
    p_t_get.add_argument("traffic_id")
    p_t_get.set_defaults(_handler=traffic_cmd.cmd_traffic_get)

    # 10. hitl
    p_hitl = commands.add_parser(
        "hitl", help="human-in-the-loop approvals, operator questions, and login takeover"
    )
    hitl_sub = p_hitl.add_subparsers(dest="hitl_command", required=True)

    p_h_apps = hitl_sub.add_parser("approvals", parents=[common], help="list approvals")
    p_h_apps.add_argument("pid")
    p_h_apps.add_argument("--history", action="store_true", default=False)
    p_h_apps.add_argument(
        "--status",
        choices=["all", "approved", "denied", "expired", "cancelled"],
        default=None,
    )
    p_h_apps.set_defaults(_handler=hitl_cmd.cmd_hitl_approvals)

    p_h_approve = hitl_sub.add_parser("approve", parents=[common], help="approve a request")
    p_h_approve.add_argument("pid")
    p_h_approve.add_argument("approval_id")
    p_h_approve.add_argument("--note", default="")
    p_h_approve.add_argument("--by", default="cli-operator")
    p_h_approve.set_defaults(
        _handler=lambda a, c, r: hitl_cmd.cmd_hitl_decide_approval(
            a, c, r, approved=True
        )
    )

    p_h_deny = hitl_sub.add_parser("deny", parents=[common], help="deny a request")
    p_h_deny.add_argument("pid")
    p_h_deny.add_argument("approval_id")
    p_h_deny.add_argument("--note", default="")
    p_h_deny.add_argument("--by", default="cli-operator")
    p_h_deny.set_defaults(
        _handler=lambda a, c, r: hitl_cmd.cmd_hitl_decide_approval(
            a, c, r, approved=False
        )
    )

    p_h_q = hitl_sub.add_parser("questions", parents=[common], help="list operator questions")
    p_h_q.add_argument("pid")
    p_h_q.add_argument("--all", action="store_true", default=False)
    p_h_q.set_defaults(_handler=hitl_cmd.cmd_hitl_questions)

    p_h_ans = hitl_sub.add_parser("answer", parents=[common], help="answer an operator question")
    p_h_ans.add_argument("pid")
    p_h_ans.add_argument("request_id")
    p_h_ans.add_argument("answer")
    p_h_ans.set_defaults(_handler=hitl_cmd.cmd_hitl_answer)

    p_h_cancel = hitl_sub.add_parser(
        "cancel-question", parents=[common], help="cancel an operator question"
    )
    p_h_cancel.add_argument("pid")
    p_h_cancel.add_argument("request_id")
    p_h_cancel.add_argument("--reason", default=None)
    p_h_cancel.set_defaults(_handler=hitl_cmd.cmd_hitl_cancel_question)

    p_h_login = hitl_sub.add_parser("login", help="runtime login assistance")
    h_login_sub = p_h_login.add_subparsers(dest="login_action", required=True)
    p_hl_status = h_login_sub.add_parser("status", parents=[common], help="show login state")
    p_hl_status.add_argument("pid")
    p_hl_status.set_defaults(_handler=hitl_cmd.cmd_hitl_login_status)

    p_hl_prepare = h_login_sub.add_parser(
        "prepare", parents=[common], help="prepare interactive browser login session"
    )
    p_hl_prepare.add_argument("pid")
    p_hl_prepare.add_argument("--account", choices=["A", "B"], required=True)
    p_hl_prepare.set_defaults(_handler=hitl_cmd.cmd_hitl_login_prepare)

    p_hl_skip = h_login_sub.add_parser(
        "skip", parents=[common], help="skip login for a session/site"
    )
    p_hl_skip.add_argument("pid")
    p_hl_skip.add_argument("--session-id", required=True)
    p_hl_skip.add_argument("--request-id", default=None)
    p_hl_skip.set_defaults(_handler=hitl_cmd.cmd_hitl_login_skip)

    # 11. report
    p_report = commands.add_parser(
        "report", help="generate, monitor, cancel, and export final reports"
    )
    report_sub = p_report.add_subparsers(dest="report_command", required=True)

    p_r_prof = report_sub.add_parser("profiles", parents=[common], help="list report profiles")
    p_r_prof.add_argument("pid")
    p_r_prof.set_defaults(_handler=report_cmd.cmd_report_profiles)

    p_r_gen = report_sub.add_parser("generate", parents=[common], help="start report generation")
    p_r_gen.add_argument("pid")
    p_r_gen.add_argument("--model", required=True)
    p_r_gen.add_argument("--profile", default=None)
    p_r_gen.add_argument("--no-repro", action="store_true", default=False)
    p_r_gen.add_argument("--wait", action="store_true", default=False)
    p_r_gen.add_argument("--interval", type=float, default=2.0)
    p_r_gen.set_defaults(_handler=report_cmd.cmd_report_generate)

    p_r_stat = report_sub.add_parser("status", parents=[common], help="latest report run status")
    p_r_stat.add_argument("pid")
    p_r_stat.set_defaults(_handler=report_cmd.cmd_report_status)

    p_r_cancel = report_sub.add_parser("cancel", parents=[common], help="cancel report run")
    p_r_cancel.add_argument("pid")
    p_r_cancel.add_argument("generation_id")
    p_r_cancel.set_defaults(_handler=report_cmd.cmd_report_cancel)

    p_r_exp = report_sub.add_parser("export", parents=[common], help="export saved report or bundle")
    p_r_exp.add_argument("pid")
    p_r_exp.add_argument("--format", choices=["md", "zip"], default="md")
    p_r_exp.add_argument("--revision", default=None)
    p_r_exp.add_argument(
        "--mode", choices=["external_delivery", "internal_audit"], default=None
    )
    p_r_exp.add_argument("-o", "--output", default=None)
    p_r_exp.set_defaults(_handler=report_cmd.cmd_report_export)

    # 12. model
    p_model = commands.add_parser(
        "model", help="inspect models and manage LLM registry, leases, faults, and stage routing"
    )
    model_sub = p_model.add_subparsers(dest="model_command", required=True)

    p_m_list = model_sub.add_parser("list", parents=[common], help="list available models")
    p_m_list.add_argument(
        "--admin", action="store_true", default=False, help="query /api/admin/models"
    )
    p_m_list.set_defaults(_handler=model_cmd.cmd_model_list)

    p_m_stat = model_sub.add_parser("status", parents=[common], help="admin LLM registry status")
    p_m_stat.set_defaults(_handler=model_cmd.cmd_model_status)

    p_m_leases = model_sub.add_parser("leases", parents=[common], help="list LLM capacity leases")
    p_m_leases.add_argument("--key-id", default=None)
    p_m_leases.add_argument("--model-id", default=None)
    p_m_leases.add_argument("--state", default=None)
    p_m_leases.add_argument("--limit", type=int, default=100)
    p_m_leases.set_defaults(_handler=model_cmd.cmd_model_leases)

    p_m_cfg = model_sub.add_parser("config", help="manage LLM registry config")
    m_cfg_sub = p_m_cfg.add_subparsers(dest="config_action", required=True)
    p_mc_get = m_cfg_sub.add_parser("get", parents=[common], help="get LLM config")
    p_mc_get.set_defaults(_handler=model_cmd.cmd_model_config_get)

    p_mc_prev = m_cfg_sub.add_parser("preview", parents=[common], help="preview LLM config change")
    p_mc_prev.add_argument("-f", "--file", required=True)
    p_mc_prev.set_defaults(_handler=model_cmd.cmd_model_config_preview)

    p_mc_apply = m_cfg_sub.add_parser("apply", parents=[common], help="apply LLM config change")
    p_mc_apply.add_argument("-f", "--file", required=True)
    p_mc_apply.set_defaults(_handler=model_cmd.cmd_model_config_apply)

    p_m_faults = model_sub.add_parser("faults", help="manage model binding faults")
    m_faults_sub = p_m_faults.add_subparsers(dest="faults_action", required=True)
    p_mf_list = m_faults_sub.add_parser("list", parents=[common], help="list binding faults")
    p_mf_list.set_defaults(_handler=model_cmd.cmd_model_faults_list)

    p_mf_clear = m_faults_sub.add_parser("clear", parents=[common], help="clear a binding fault")
    p_mf_clear.add_argument("--key-id", required=True)
    p_mf_clear.add_argument("--model-id", required=True)
    p_mf_clear.add_argument("--expected-revision", type=int, required=True)
    p_mf_clear.set_defaults(_handler=model_cmd.cmd_model_faults_clear)

    p_m_stages = model_sub.add_parser("stages", help="manage scenario stage model routes")
    m_stages_sub = p_m_stages.add_subparsers(dest="stages_action", required=True)
    p_ms_get = m_stages_sub.add_parser("get", parents=[common], help="get stage model routes")
    p_ms_get.set_defaults(_handler=model_cmd.cmd_model_stages_get)

    p_ms_apply = m_stages_sub.add_parser("apply", parents=[common], help="apply stage model routes")
    p_ms_apply.add_argument("-f", "--file", required=True)
    p_ms_apply.set_defaults(_handler=model_cmd.cmd_model_stages_apply)

    # 13. skill
    p_skill = commands.add_parser(
        "skill", help="local governance for container/dast/skills/ (list, lint, eval)"
    )
    skill_sub = p_skill.add_subparsers(dest="skill_command", required=True)

    p_sk_list = skill_sub.add_parser("list", parents=[common], help="list skills")
    p_sk_list.add_argument("--dir", default=None, help="path to skills directory")
    p_sk_list.set_defaults(_mode="local", _handler=skill_cmd.cmd_skill_list)

    p_sk_lint = skill_sub.add_parser(
        "lint", parents=[common], help="lint skill frontmatter, links, and eval schemas"
    )
    p_sk_lint.add_argument("--dir", default=None, help="path to skills directory")
    p_sk_lint.add_argument(
        "--strict", action="store_true", default=False, help="fail on warnings as well"
    )
    p_sk_lint.set_defaults(_mode="local", _handler=skill_cmd.cmd_skill_lint)

    p_sk_eval = skill_sub.add_parser(
        "eval", parents=[common], help="summarize evals/cases.json coverage against EVALS.md"
    )
    p_sk_eval.add_argument("--dir", default=None, help="path to skills directory")
    p_sk_eval.add_argument("skill_name", nargs="?", default=None)
    p_sk_eval.set_defaults(_mode="local", _handler=skill_cmd.cmd_skill_eval)

    return parser


def _resolve_output_mode(args: argparse.Namespace) -> OutputMode:
    as_json = bool(getattr(args, "output_json", False))
    as_yaml = bool(getattr(args, "output_yaml", False))
    if as_json and as_yaml:
        raise UsageError("--json and --yaml are mutually exclusive")
    if as_json:
        return "json"
    if as_yaml:
        return "yaml"
    return "human"


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    http_client: httpx.Client | None = None,
    uvicorn_run: Callable[..., Any] | None = None,
    stdout=None,
    stderr=None,
    load_env: bool = True,
) -> int:
    if load_env:
        load_dotenv(".env.local")
        load_dotenv(".env")

    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    mode = getattr(args, "_mode", "api")
    if mode == "serve":
        if uvicorn_run is None:
            import uvicorn

            uvicorn_run = uvicorn.run
        return serve_cmd.cmd_serve(args, parser=parser, uvicorn_run=uvicorn_run)

    out_stream = stdout or sys.stdout
    err_stream = stderr or sys.stderr

    try:
        output_mode = _resolve_output_mode(args)
        renderer = OutputRenderer(output_mode, stdout=out_stream, stderr=err_stream)

        if mode == "local":
            return int(args._handler(args, renderer))

        server_url = (
            getattr(args, "server_url", None)
            or os.getenv("CYBER_AGENT_URL")
            or DEFAULT_SERVER_URL
        )
        admin_token_env = getattr(args, "admin_token_env", DEFAULT_ADMIN_TOKEN_ENV)
        timeout = float(getattr(args, "timeout", DEFAULT_TIMEOUT))
        if not math.isfinite(timeout) or timeout <= 0:
            raise UsageError(
                f"--timeout must be a finite positive number, got: {timeout!r}"
            )

        with ApiClient(
            server_url,
            admin_token_env=admin_token_env,
            timeout=timeout,
            http_client=http_client,
        ) as client:
            if mode == "doctor":
                return serve_cmd.cmd_doctor(
                    args,
                    client,
                    renderer,
                    dispatcher_url=getattr(args, "dispatcher_url", None),
                )
            return int(args._handler(args, client, renderer))
    except CliError as exc:
        err_stream.write(f"error: {exc.message}\n")
        err_stream.flush()
        return exc.exit_code


def main(argv: Sequence[str] | None = None) -> None:
    code = run_cli(argv)
    if code:
        sys.exit(code)
