"""Recognize a small set of definitely local shell reads; uncertain commands use AI."""

from agent_dispatcher.approvals.shell_inspect import tokenize

READS = {
    "pwd",
    "ls",
    "find",
    "head",
    "tail",
    "wc",
    "stat",
    "cat",
    "rg",
    "grep",
    "echo",
    "printf",
}
SEPARATORS = {";", "&&", "||", "|"}


def is_local_read(tool: str, command: str) -> bool:
    if tool.lower() != "bash" or any(
        char in command for char in ("$", "`", "(", ")", "#")
    ):
        return False
    if "/dev/tcp" in command or "/dev/udp" in command:
        return False
    try:
        tokens = tokenize(command, comments=False)
    except ValueError:
        return False
    if not tokens:
        return False
    start = True
    name = ""
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token in SEPARATORS:
            if start:
                return False
            start = True
        elif token in {">", ">>"}:
            if start or index + 1 >= len(tokens) or tokens[index + 1] != "/dev/null":
                return False
            index += 1
        elif any(char in token for char in ";&|<>"):
            return False
        elif start:
            name = token.removeprefix("/usr/bin/").removeprefix("/bin/")
            if name not in READS:
                return False
            start = False
        elif name == "find" and token in {
            "-exec",
            "-execdir",
            "-ok",
            "-okdir",
            "-delete",
            "-fprint",
            "-fprint0",
            "-fprintf",
            "-fls",
        }:
            return False
        elif name == "rg" and (token == "--pre" or token.startswith("--pre=")):
            return False
        index += 1
    return not start or tokens[-1] == ";"
