"""Compound Bash command unwinding and deterministic high-risk pattern inspection.

Recursively unwinds shell lists,
pipelines, command wrappers (env/timeout/nohup/sudo/find -exec/xargs), and
nested shell -c / eval payloads up to a bounded depth so obfuscated dangerous
commands cannot slip past deterministic approval gates.
"""

from __future__ import annotations

import re
import shlex

MAX_NESTED_DEPTH = 3
SEPARATORS = frozenset({";", "&&", "||", "|", "&"})
SHELL_BINARIES = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish"})
SIMPLE_WRAPPERS = frozenset({"command", "builtin", "exec", "nohup", "sudo", "xargs"})
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*")
PIPE_TO_SHELL_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:ba|z|da|k)?sh\b",
    re.IGNORECASE,
)


def _basename(token: str) -> str:
    return token.rsplit("/", 1)[-1]


def tokenize(command: str, *, comments: bool) -> list[str]:
    """POSIX shell tokens with ;&|<> as separate punctuation and newlines as ``;``.

    Raises ValueError on unbalanced quotes. Shared by the local-read allowlist
    (comments off: a ``#`` stays in its token) and the risk denylist.
    """
    lexer = shlex.shlex(
        command.replace("\n", ";"), posix=True, punctuation_chars=";&|<>"
    )
    lexer.whitespace_split = True
    lexer.commenters = "#" if comments else ""
    return list(lexer)


def _split_segments(command: str) -> list[list[str]]:
    tokens = tokenize(command, comments=True)
    segments: list[list[str]] = []
    current: list[str] = []
    for tok in tokens:
        if tok in SEPARATORS:
            if current:
                segments.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        segments.append(current)
    return segments


def _strip_leading_assignments(argv: list[str]) -> list[str]:
    idx = 0
    while idx < len(argv) and ENV_ASSIGN_RE.match(argv[idx]):
        idx += 1
    return argv[idx:]


def _strip_wrapper(argv: list[str]) -> list[str] | None:
    if not argv:
        return None
    cmd = _basename(argv[0])
    rest = argv[1:]
    if cmd == "env":
        idx = 0
        while idx < len(rest):
            tok = rest[idx]
            if tok == "--":
                idx += 1
                break
            if tok in {"-u", "--unset", "-C", "--chdir"}:
                idx += 2
                continue
            if tok == "-S" and idx + 1 < len(rest):
                try:
                    return shlex.split(rest[idx + 1]) + rest[idx + 2 :]
                except ValueError:
                    return None
            if tok.startswith("-") or ENV_ASSIGN_RE.match(tok):
                idx += 1
                continue
            break
        return rest[idx:] or None
    if cmd in {"timeout", "nice", "ionice", "stdbuf"}:
        idx = 0
        while idx < len(rest):
            tok = rest[idx]
            if tok == "--":
                idx += 1
                break
            if tok.startswith("-"):
                idx += 1
                continue
            # timeout takes a duration positional arg before the command
            if cmd == "timeout" and re.fullmatch(r"\d+(?:\.\d+)?[smhd]?", tok):
                idx += 1
                continue
            break
        return rest[idx:] or None
    if cmd in SIMPLE_WRAPPERS:
        idx = 0
        while idx < len(rest) and rest[idx].startswith("-"):
            if rest[idx] == "--":
                idx += 1
                break
            idx += 1
        return rest[idx:] or None
    if cmd == "find":
        for flag in ("-exec", "-execdir", "-ok", "-okdir"):
            if flag in rest:
                pos = rest.index(flag) + 1
                inner = []
                while pos < len(rest) and rest[pos] not in {";", "+"}:
                    inner.append(rest[pos])
                    pos += 1
                return inner or None
    return None


def _nested_shell_payload(argv: list[str]) -> str | None:
    if not argv:
        return None
    cmd = _basename(argv[0])
    if cmd == "eval" and len(argv) >= 2:
        return " ".join(argv[1:])
    if cmd in SHELL_BINARIES:
        for idx, tok in enumerate(argv[1:], start=1):
            if tok in {"-c", "--command", "-lc", "-ec", "-xc"} and idx + 1 < len(argv):
                return argv[idx + 1]
    return None


def extract_commands(command: str, *, max_depth: int = MAX_NESTED_DEPTH) -> list[list[str]]:
    """Return every simple argv found after unwinding wrappers and nested shells."""
    if not command or not command.strip():
        return []
    out: list[list[str]] = []

    def walk(raw: str, depth: int) -> None:
        if depth > max_depth:
            return
        try:
            segments = _split_segments(raw)
        except ValueError:
            return
        for seg in segments:
            argv = _strip_leading_assignments(seg)
            if not argv:
                continue
            cur = argv
            for _ in range(6):
                out.append(cur)
                nested = _nested_shell_payload(cur)
                if nested:
                    walk(nested, depth + 1)
                unwrapped = _strip_wrapper(cur)
                if not unwrapped:
                    break
                cur = _strip_leading_assignments(unwrapped)
                if not cur:
                    break

    walk(command, 0)
    return out


def deterministic_risk_reason(tool: str, command: str) -> str | None:
    """Return a non-empty reason if deterministic AST inspection proves high risk.

    When non-None, EgressClassifier MUST require human approval regardless of
    any LLM opinion. This is a fast path to approval, not a gate: None means
    only "no known pattern", and the command still goes to the Closed Judge
    unless local_commands proves it a plain local read.
    """
    if tool.lower() != "bash":
        return None
    if PIPE_TO_SHELL_RE.search(command):
        return "确定性检查：检测到远程脚本管道执行（curl/wget | sh），需人工审批。"
    for argv in extract_commands(command):
        cmd = _basename(argv[0]).lower()
        args = argv[1:]
        if cmd == "rm" and any(
            tok in {"/", "/*", "--no-preserve-root"} for tok in args
        ):
            return "确定性检查：检测到高危根路径删除命令，需人工审批。"
        if cmd in {"mkfs", "mkfs.ext4", "fdisk", "wipefs", "shutdown", "reboot"}:
            return f"确定性检查：检测到系统破坏性命令 {cmd}，需人工审批。"
        if cmd == "dd" and any(tok.startswith("of=/dev/") for tok in args):
            return "确定性检查：检测到直接写入块设备（dd of=/dev/...），需人工审批。"
        if cmd == "git" and len(args) >= 1 and args[0] == "push" and any(
            tok in {"--force", "-f", "--force-with-lease"} for tok in args[1:]
        ):
            return "确定性检查：检测到强制推送（git push --force），需人工审批。"
        if any(
            re.search(r"/proc/(?:\d+|self)/environ", tok) for tok in args
        ):
            return "确定性检查：检测到读取进程环境变量（/proc/*/environ），需人工审批。"
    return None
