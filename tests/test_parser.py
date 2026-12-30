import tempfile
from pathlib import Path

from attack_mapper.parser import (coverage_from_file, normalize_technique,
                                   scan_directory)


def _write(tmp, name, text):
    p = Path(tmp) / name
    p.write_text(text, encoding="utf-8")
    return p


def test_normalize_technique():
    assert normalize_technique("attack.t1558.003") == "T1558.003"
    assert normalize_technique("T1059") == "T1059"
    assert normalize_technique("attack.T1021.002") == "T1021.002"
    assert normalize_technique("mitre_execution") is None
    assert normalize_technique("not a tag") is None


def test_sigma_rule_tags(tmp_path):
    rule = """
title: Test Sigma Rule
tags:
  - attack.credential-access
  - attack.t1558.003
  - attack.t1003.001
"""
    p = _write(tmp_path, "r.yml", rule)
    cov = coverage_from_file(p)
    assert len(cov) == 1
    assert cov[0].rule_name == "Test Sigma Rule"
    assert cov[0].techniques == {"T1558.003", "T1003.001"}


def test_falco_list_of_rules(tmp_path):
    rule = """
- rule: Shell in container
  desc: test
  tags: [container, shell, T1059.004]
- rule: Privesc
  desc: test
  tags: [container, T1548]
- macro: some_macro
  condition: evt.type=execve
"""
    p = _write(tmp_path, "falco.yaml", rule)
    cov = coverage_from_file(p)
    names = {c.rule_name for c in cov}
    assert "Shell in container" in names
    assert "Privesc" in names
    techs = set()
    for c in cov:
        techs |= c.techniques
    assert techs == {"T1059.004", "T1548"}


def test_falco_mitre_field(tmp_path):
    rule = """
- rule: With mitre field
  desc: test
  mitre:
    - T1496
"""
    p = _write(tmp_path, "f.yaml", rule)
    cov = coverage_from_file(p)
    assert cov[0].techniques == {"T1496"}


def test_rule_without_techniques_skipped(tmp_path):
    _write(tmp_path, "n.yml", "title: No tags\ntags: [foo, bar]\n")
    cov = coverage_from_file(Path(tmp_path) / "n.yml")
    assert cov == []


def test_scan_directory_recursive(tmp_path):
    (Path(tmp_path) / "sub").mkdir()
    _write(tmp_path, "a.yml", "title: A\ntags: [attack.t1059]\n")
    _write(Path(tmp_path) / "sub", "b.yml", "title: B\ntags: [attack.t1003.001]\n")
    cov = scan_directory(str(tmp_path))
    assert len(cov) == 2


def test_malformed_yaml_does_not_crash(tmp_path):
    _write(tmp_path, "bad.yml", "title: X\n  tags: [unclosed\n:::")
    # should simply yield nothing, not raise
    cov = coverage_from_file(Path(tmp_path) / "bad.yml")
    assert cov == []
