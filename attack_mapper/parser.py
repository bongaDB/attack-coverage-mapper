"""Extract MITRE ATT&CK technique IDs from detection rules.

Supports two rule formats:
  - Sigma  (YAML): technique tags look like `attack.t1558.003` in the `tags:` list
  - Falco  (YAML): tags may be `T1059` / `mitre_execution` / `attack.t1059` in the
                   `tags:` list of each rule, or inside custom fields.

We pull out normalised technique IDs (e.g. "T1558.003", "T1059") and remember
which rule(s) each came from, so coverage can be counted and attributed.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

import yaml

# Matches a technique id with optional sub-technique: T1059 or T1059.004
# (case-insensitive; may appear bare or prefixed with "attack.").
TECHNIQUE_RE = re.compile(r"(?:attack\.)?(T\d{4}(?:\.\d{3})?)", re.IGNORECASE)


@dataclass
class RuleCoverage:
    rule_name: str
    source_file: str
    techniques: set[str] = field(default_factory=set)


def normalize_technique(raw: str) -> str | None:
    """Return a canonical technique id (upper T, dotted sub) or None."""
    m = TECHNIQUE_RE.fullmatch(raw.strip())
    if not m:
        # also handle tags embedded in longer strings
        m = TECHNIQUE_RE.search(raw.strip())
        if not m:
            return None
    tid = m.group(1).upper()
    return tid


def _extract_from_tags(tags) -> set[str]:
    out: set[str] = set()
    if isinstance(tags, str):
        tags = [tags]
    if not isinstance(tags, (list, tuple)):
        return out
    for t in tags:
        if not isinstance(t, str):
            continue
        tid = normalize_technique(t)
        if tid:
            out.add(tid)
    return out


def parse_yaml_documents(path: Path) -> Iterator[dict]:
    """Yield each YAML document in a file (Sigma/Falco may be multi-doc)."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return
    try:
        for doc in yaml.safe_load_all(text):
            if isinstance(doc, dict):
                yield doc
            elif isinstance(doc, list):
                # Falco rule files are a top-level list of rule/macro/list items.
                for item in doc:
                    if isinstance(item, dict):
                        yield item
    except yaml.YAMLError:
        return


def coverage_from_file(path: Path) -> list[RuleCoverage]:
    """Extract RuleCoverage entries from one rule file."""
    results: list[RuleCoverage] = []
    for doc in parse_yaml_documents(path):
        # Sigma: title + tags. Falco: rule + tags (+ sometimes mitre fields).
        name = doc.get("title") or doc.get("rule") or doc.get("name") or path.stem
        techniques = set()

        techniques |= _extract_from_tags(doc.get("tags"))

        # Falco custom "mitre" field, or any field whose value holds a Txxxx.
        for key in ("mitre", "mitre_attack", "attack"):
            val = doc.get(key)
            if isinstance(val, str):
                tid = normalize_technique(val)
                if tid:
                    techniques.add(tid)
            elif isinstance(val, (list, tuple)):
                techniques |= _extract_from_tags(val)

        if techniques:
            results.append(RuleCoverage(str(name), str(path), techniques))
    return results


def scan_directory(root: str, patterns=("*.yml", "*.yaml")) -> list[RuleCoverage]:
    """Walk a directory and collect coverage from every matching rule file."""
    base = Path(root)
    out: list[RuleCoverage] = []
    seen_files = set()
    for pat in patterns:
        for p in base.rglob(pat):
            if p.is_file() and p not in seen_files:
                seen_files.add(p)
                out.extend(coverage_from_file(p))
    return out
