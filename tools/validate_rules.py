#!/usr/bin/env python3
"""Validate the Sigma rules under rules/.

Checks what the Sigma tooling does not catch on its own and what keeps the repo consistent:
required fields, unique UUIDs, ATT&CK tag format, allowed status/level values, file naming,
and that every selection used in `condition` exists (and every selection is used).

Exit code 1 if any rule fails. Usage: python tools/validate_rules.py [rules_dir]
"""
from __future__ import annotations

import re
import sys
import uuid
from pathlib import Path

import yaml

REQUIRED = ("title", "id", "status", "description", "author", "date", "tags", "logsource", "detection", "level")
STATUS = {"experimental", "test", "stable", "deprecated"}
LEVELS = {"informational", "low", "medium", "high", "critical"}
TAG_RE = re.compile(r"^attack\.(t\d{4}(\.\d{3})?|g\d{4}|s\d{4})$")
# ATT&CK v20 tactic names (Defense Evasion was split into Stealth and Defense Impairment)
TACTICS = {
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery",
    "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
}
NAME_RE = re.compile(r"^[a-z0-9]+(_[a-z0-9]+)*\.yml$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
CONDITION_WORDS = {"and", "or", "not", "of", "all", "them", "1", "any"}


def condition_names(condition: str) -> set[str]:
    tokens = re.findall(r"[A-Za-z0-9_*]+", condition)
    return {t for t in tokens if t.lower() not in CONDITION_WORDS}


def check_rule(path: Path, seen_ids: dict[str, Path]) -> list[str]:
    errors: list[str] = []
    if not NAME_RE.match(path.name):
        errors.append("file name must be lowercase snake_case .yml")
    try:
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return [f"invalid YAML: {exc}"]
    if not isinstance(rule, dict):
        return ["not a YAML mapping"]

    for key in REQUIRED:
        if key not in rule:
            errors.append(f"missing field '{key}'")

    rid = str(rule.get("id", ""))
    try:
        uuid.UUID(rid)
    except ValueError:
        errors.append(f"id '{rid}' is not a UUID")
    if rid in seen_ids:
        errors.append(f"duplicate id, also in {seen_ids[rid]}")
    seen_ids[rid] = path

    if rule.get("status") not in STATUS:
        errors.append(f"status must be one of {sorted(STATUS)}")
    if rule.get("level") not in LEVELS:
        errors.append(f"level must be one of {sorted(LEVELS)}")
    if "date" in rule and not DATE_RE.match(str(rule["date"])):
        errors.append("date must be YYYY-MM-DD")

    tags = rule.get("tags") or []
    bad = [t for t in tags if not (TAG_RE.match(str(t)) or str(t).removeprefix("attack.") in TACTICS)]
    if bad:
        errors.append(f"bad ATT&CK tags: {bad}")
    if not any(re.match(r"^attack\.t\d{4}", str(t)) for t in tags):
        errors.append("needs at least one ATT&CK technique tag (attack.tNNNN)")

    fps = rule.get("falsepositives") or []
    if not fps:
        errors.append("falsepositives is empty (write 'Unlikely' if nothing applies)")
    elif any(str(fp).strip().lower() == "unknown" for fp in fps):
        errors.append("falsepositives must not be 'Unknown': describe what can trigger it")

    logsource = rule.get("logsource") or {}
    if not ({"product", "category", "service"} & set(logsource)):
        errors.append("logsource needs product, category or service")

    detection = rule.get("detection") or {}
    condition = detection.get("condition")
    if not condition:
        errors.append("detection has no condition")
    else:
        conditions = condition if isinstance(condition, list) else [condition]
        selections = {k for k in detection if k != "condition" and k != "timeframe"}
        used: set[str] = set()
        for cond in conditions:
            for name in condition_names(str(cond)):
                if "*" in name:
                    matched = {s for s in selections if re.fullmatch(name.replace("*", ".*"), s)}
                    if not matched:
                        errors.append(f"condition pattern '{name}' matches no selection")
                    used |= matched
                elif name not in selections:
                    errors.append(f"condition uses undefined selection '{name}'")
                else:
                    used.add(name)
        unused = selections - used
        if unused:
            errors.append(f"selections never used in condition: {sorted(unused)}")
    return errors


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "rules")
    rules = sorted(root.rglob("*.yml"))
    seen: dict[str, Path] = {}
    failed = 0
    for path in rules:
        errors = check_rule(path, seen)
        if errors:
            failed += 1
            for err in errors:
                print(f"{path}: {err}")
    print(f"{len(rules)} rules checked, {failed} with errors")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
