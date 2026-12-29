import ast
from pathlib import Path


def test_dispatcher_source_has_no_scenario_imports() -> None:
    root = Path(__file__).parents[2] / "src" / "agent_dispatcher"
    imports = []
    for path in root.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                imports.extend(item.name for item in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.append(node.module)
    assert imports
    assert not any(name.split(".")[0] == "cyber_agent" for name in imports)
