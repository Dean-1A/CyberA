"""Import complete scope text obtained via a browsing/data-access skill.

No HTTP requests: acquisition belongs to the skill, parsing and validation
belong here. This also works for pages requiring a human browser session.
"""

import argparse
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

from cyber_agent.reports.profiles import (
    AssetCandidate,
    AssetCatalog,
    ReportProfile,
    TypeCatalog,
    load_profile,
    parse_profile,
)


def import_asset_catalog(profile, text, *, source_url, captured_on):
    source = profile.asset_source
    if source is None or source.url != source_url:
        raise ValueError("asset source does not match profile")
    start = text.find(source.start_marker)
    end = text.find(source.end_marker, start + len(source.start_marker))
    if start < 0 or end < 0:
        raise ValueError("scope boundaries missing; keep the previous catalog")
    scope = text[start + len(source.start_marker):end]
    tier, assets = None, []
    for line in scope.splitlines():
        line = line.strip().lstrip("\ufeff")
        if not line:
            continue
        marker = line.rstrip(":：")
        if marker in source.tiers:
            tier = marker
            continue
        if tier is None:
            raise ValueError("asset has no tier")
        if len(re.findall(r"https?://", line)) > 1:
            raise ValueError("multiple labels on one line; preserve page line breaks")
        # Rendered HTML paragraphs may place several labels on one line.
        # Labels may contain spaces (e.g. Example Portal); use rendered line breaks
        # from the scope element rather than guessing boundaries from names.
        assets.append(AssetCandidate(label=line, tier=tier, source_text=line))
    if not assets or {a.tier for a in assets} != set(source.tiers):
        raise ValueError("scope tiers incomplete; keep the previous catalog")
    labels = [a.label for a in assets]
    if len(labels) != len(set(labels)):
        raise ValueError("duplicate assets; review page extraction")
    catalog = AssetCatalog(source_url=source_url, captured_on=captured_on,
                           source_sha256=hashlib.sha256(text.encode()).hexdigest(), assets=assets)
    data = profile.model_dump(mode="json")
    data["asset_catalog"] = catalog.model_dump(mode="json")
    return ReportProfile.model_validate(data)


def import_type_catalog(profile, text, *, source_url, captured_on):
    source = profile.type_source
    if source is None or source.url != source_url:
        raise ValueError("type source does not match profile")
    extracted = json.loads(text)
    # Completeness is attested by the browsing skill after traversing branches,
    # not inferred from the number of options in an arbitrary JSON document.
    if not isinstance(extracted, dict) or extracted.get("complete") is not True:
        raise ValueError("type extraction incomplete; keep the previous catalog")
    if set(extracted) != {"complete", "options"}:
        raise ValueError("invalid type extraction")
    catalog = TypeCatalog(source_url=source_url, captured_on=captured_on,
                          source_sha256=hashlib.sha256(text.encode()).hexdigest(), **extracted)
    data = profile.model_dump(mode="json")
    data["type_catalog"] = catalog.model_dump(mode="json")
    return ReportProfile.model_validate(data)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--kind", choices=["assets", "types"], default="assets")
    parser.add_argument("--text", type=Path, required=True)
    parser.add_argument("--source-url", required=True)
    parser.add_argument("--captured-on", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    importer = import_type_catalog if args.kind == "types" else import_asset_catalog
    # Sequential imports must extend the last published operator profile, not
    # silently restart from the packaged defaults on every invocation.
    current = (parse_profile(args.profile, args.output.read_text(encoding="utf-8"))
               if args.output.exists() else load_profile(args.profile))
    profile = importer(current, args.text.read_text(encoding="utf-8"),
                       source_url=args.source_url, captured_on=args.captured_on)
    output = profile.model_dump_json(indent=2)
    if len(profile.model_dump_json().encode("utf-8")) > 32000:
        raise ValueError("profile too large")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.output.parent,
                                         prefix=f".{args.output.name}-", suffix=".tmp", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(output + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(args.output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
