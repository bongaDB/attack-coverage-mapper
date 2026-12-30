"""Build a MITRE ATT&CK Navigator layer (format 4.5) from rule coverage.

Schema verified against mitre-attack/attack-navigator LAYERFORMATv4_5.md and
official MITRE layer files (Dec 2026): versions.layer "4.5",
versions.navigator "5.0.0". Techniques carry techniqueID + score; a gradient
maps the score (number of rules covering a technique) to a heatmap colour.
"""
from __future__ import annotations

from collections import Counter
from typing import Iterable

from .parser import RuleCoverage

# Layer-format constants, from the verified current spec.
LAYER_VERSION = "4.5"
NAVIGATOR_VERSION = "5.0.0"
DEFAULT_ATTACK_VERSION = "17"      # ATT&CK version the layer declares
DEFAULT_DOMAIN = "enterprise-attack"

# Heatmap gradient: low coverage -> high coverage (light yellow -> deep red).
# minValue/maxValue are filled from the data at build time.
GRADIENT_COLORS = ["#ffe8b3", "#ffb84d", "#ff7a33", "#d7191c"]


def count_coverage(coverages: Iterable[RuleCoverage]) -> Counter:
    """Map technique id -> number of rules that cover it."""
    counter: Counter = Counter()
    for cov in coverages:
        for tid in cov.techniques:
            counter[tid] += 1
    return counter


def rules_per_technique(coverages: Iterable[RuleCoverage]) -> dict[str, list[str]]:
    """Map technique id -> list of rule names (for the comment field)."""
    out: dict[str, list[str]] = {}
    for cov in coverages:
        for tid in cov.techniques:
            out.setdefault(tid, []).append(cov.rule_name)
    return out


def build_layer(
    coverages: list[RuleCoverage],
    *,
    name: str = "Detection Coverage",
    description: str = "Technique coverage generated from detection rules.",
    attack_version: str = DEFAULT_ATTACK_VERSION,
    domain: str = DEFAULT_DOMAIN,
) -> dict:
    counts = count_coverage(coverages)
    rule_map = rules_per_technique(coverages)
    max_count = max(counts.values()) if counts else 1

    techniques = []
    for tid, score in sorted(counts.items()):
        rules = rule_map.get(tid, [])
        comment = f"{score} rule(s): " + ", ".join(sorted(set(rules))[:10])
        if len(set(rules)) > 10:
            comment += ", ..."
        techniques.append({
            "techniqueID": tid,
            "score": score,
            "enabled": True,
            "comment": comment,
            "metadata": [],
            "showSubtechniques": "." in tid,
        })

    layer = {
        "name": name,
        "versions": {
            "attack": attack_version,
            "navigator": NAVIGATOR_VERSION,
            "layer": LAYER_VERSION,
        },
        "domain": domain,
        "description": description,
        "sorting": 3,  # 3 = descending by score, so best-covered rise to top
        "layout": {
            "layout": "side",
            "showName": True,
            "showID": True,
            "showAggregateScores": False,
        },
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {
            "colors": GRADIENT_COLORS,
            "minValue": 0,
            "maxValue": max_count,
        },
        "legendItems": [],
        "metadata": [
            {"name": "generated-by", "value": "attack-coverage-mapper"},
            {"name": "rules-parsed", "value": str(len(coverages))},
            {"name": "techniques-covered", "value": str(len(counts))},
        ],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "expandedSubtechniques": "none",
    }
    return layer


def coverage_summary(coverages: list[RuleCoverage]) -> dict:
    counts = count_coverage(coverages)
    return {
        "rules_with_techniques": len(coverages),
        "techniques_covered": len(counts),
        "total_mappings": sum(counts.values()),
        "top_techniques": counts.most_common(10),
    }
