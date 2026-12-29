"""Materialize operator-selected skill directories before the worker starts."""

from pathlib import Path

import yaml

SKILL_DIR = ".pi/agent/skills"


def skill_files(directories: list[str], home: str) -> dict[str, str]:
    files = {}
    names = set()
    size = 0
    for directory in directories:
        root = Path(directory)
        if not root.is_absolute() or root.is_symlink() or not root.is_dir():
            raise ValueError(
                "skill directory must be an absolute, non-symlink directory"
            )
        root = root.resolve()
        manifest = root / "SKILL.md"
        if not manifest.is_file() or manifest.is_symlink():
            raise ValueError(f"skill {root.name} requires SKILL.md")
        text = manifest.read_text(encoding="utf-8")
        parts = text.split("---", 2)
        metadata = (
            yaml.safe_load(parts[1])
            if len(parts) == 3 and not parts[0].strip()
            else None
        )
        if (
            not isinstance(metadata, dict)
            or not metadata.get("name")
            or not metadata.get("description")
        ):
            raise ValueError(
                f"skill {root.name} requires name and description frontmatter"
            )
        if metadata["name"] in names:
            raise ValueError(f"duplicate skill name: {metadata['name']}")
        names.add(metadata["name"])
        for path in sorted(root.rglob("*")):
            rel = path.relative_to(root)
            if "__pycache__" in rel.parts or path.suffix in {".pyc", ".pyo"} or path.name == ".DS_Store":
                continue
            if path.is_symlink():
                raise ValueError(f"skill {root.name} contains a symlink")
            if not path.is_file():
                continue
            if path.stat().st_size > 1_048_576:
                raise ValueError("individual skill files must be at most 1 MiB")
            size += path.stat().st_size
            if size > 4_194_304:
                raise ValueError("selected skills exceed 4 MiB")
            target = f"{home}/{SKILL_DIR}/{root.name}/{rel.as_posix()}"
            if target in files:
                raise ValueError(f"skill destination collision: {root.name}")
            files[target] = path.read_text(encoding="utf-8")
    return files
