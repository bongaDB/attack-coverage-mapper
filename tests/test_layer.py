from attack_mapper.layer import (LAYER_VERSION, NAVIGATOR_VERSION,
                                 build_layer, count_coverage, coverage_summary)
from attack_mapper.parser import RuleCoverage

# Field names allowed by the ATT&CK Navigator layer format v4.5 (from the
# official spec). Used to assert we don't emit invented fields.
SPEC_FIELDS = set("""aggregateFunction attack color colors comment countUnscored
customDataURL description divider domain enabled expandedSubtechniques filters
gradient hideDisabled label layer layout legendItems links maxValue metadata
minValue name navigator platforms score selectSubtechniquesWithParent
selectTechniquesAcrossTactics selectVisibleTechniques showAggregateScores showID
showName showSubtechniques showTacticRowBackground sorting tactic
tacticRowBackground techniqueID techniques url value versions""".split())


def _cov():
    return [
        RuleCoverage("rule A", "a.yml", {"T1558.003", "T1003.001"}),
        RuleCoverage("rule B", "b.yml", {"T1003.001"}),           # overlaps A
        RuleCoverage("rule C", "c.yml", {"T1059.004"}),
    ]


def test_count_coverage():
    counts = count_coverage(_cov())
    assert counts["T1003.001"] == 2     # covered by A and B
    assert counts["T1558.003"] == 1
    assert counts["T1059.004"] == 1


def test_layer_versions_are_current():
    layer = build_layer(_cov())
    assert layer["versions"]["layer"] == LAYER_VERSION == "4.5"
    assert layer["versions"]["navigator"] == NAVIGATOR_VERSION == "5.0.0"
    assert layer["domain"] == "enterprise-attack"


def test_layer_techniques_have_required_fields():
    layer = build_layer(_cov())
    assert len(layer["techniques"]) == 3   # three distinct techniques
    for t in layer["techniques"]:
        assert "techniqueID" in t
        assert "score" in t and isinstance(t["score"], int)
        assert "enabled" in t


def test_gradient_maxvalue_matches_data():
    layer = build_layer(_cov())
    assert layer["gradient"]["maxValue"] == 2   # top technique has 2 rules
    assert len(layer["gradient"]["colors"]) >= 2


def test_no_invented_fields():
    layer = build_layer(_cov())

    def keys(o, acc):
        if isinstance(o, dict):
            for k, v in o.items():
                acc.add(k); keys(v, acc)
        elif isinstance(o, list):
            for i in o:
                keys(i, acc)

    seen = set()
    keys(layer, seen)
    invented = seen - SPEC_FIELDS
    assert not invented, f"invented fields not in v4.5 spec: {invented}"


def test_empty_coverage_still_valid_layer():
    layer = build_layer([])
    assert layer["techniques"] == []
    assert layer["gradient"]["maxValue"] == 1   # safe default, no div-by-zero
    assert layer["versions"]["layer"] == "4.5"


def test_summary():
    s = coverage_summary(_cov())
    assert s["techniques_covered"] == 3
    assert s["total_mappings"] == 4            # 2+1+1
    assert s["top_techniques"][0] == ("T1003.001", 2)
