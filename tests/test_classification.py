import pytest

from src.classification import (
    Rank,
    Verdict,
    assess,
    evaluate_compliance,
    expression_rank,
    license_terms,
    needs_review,
)


def test_permissive_licenses():
    rec, comm_ok, blockers = evaluate_compliance(["MIT", "BSD-3-Clause"])
    assert rec == "Apache-2.0"
    assert comm_ok is True
    assert len(blockers) == 0


def test_agpl_blocker():
    rec, comm_ok, blockers = evaluate_compliance(["MIT", "AGPL-3.0-only"])
    assert rec == "AGPL-3.0-only"
    assert comm_ok is False
    assert "AGPL-3.0-only" in blockers


@pytest.mark.parametrize("expression, rank", [
    ("MIT", Rank.PERMISSIVE),
    ("LicenseRef-scancode-public-domain", Rank.PERMISSIVE),
    ("LGPL-2.1-or-later", Rank.WEAK_COPYLEFT),
    ("MPL-2.0", Rank.WEAK_COPYLEFT),
    ("Apache-2.0 OR LGPL-3.0-only", Rank.PERMISSIVE),
    ("MIT OR GPL-3.0-only", Rank.PERMISSIVE),
    ("MIT AND GPL-3.0-only", Rank.STRONG_COPYLEFT),
    ("GPL-3.0-or-later WITH GCC-exception-3.1", Rank.WEAK_COPYLEFT),
    ("GPL-2.0-only WITH Classpath-exception-2.0", Rank.WEAK_COPYLEFT),
    ("GPL-2.0-only", Rank.STRONG_COPYLEFT),
    ("AGPL-3.0-or-later", Rank.NETWORK_COPYLEFT),
    ("AGPL-3.0-only OR LicenseRef-scancode-commercial-license", Rank.NETWORK_COPYLEFT),
    ("LicenseRef-scancode-proprietary-license", Rank.PROPRIETARY),
    ("LicenseRef-scancode-other-copyleft", Rank.REVIEW),
    ("LicenseRef-scancode-unknown-license-reference", Rank.REVIEW),
    ("Some License 1.0", Rank.REVIEW),
    ("Apache 2.0 (see LICENSE)", Rank.REVIEW),
    ("", Rank.REVIEW),
    (None, Rank.REVIEW),
])
def test_expression_rank(expression, rank):
    assert expression_rank(expression) == rank


def test_lgpl_and_dual_licenses_are_not_blockers():
    rec, comm_ok, blockers = evaluate_compliance(
        ["LGPL-2.1-only", "Apache-2.0 OR LGPL-3.0-only", "GPL-3.0-or-later WITH GCC-exception-3.1"])
    assert (rec, comm_ok, blockers) == ("Apache-2.0", True, [])


def test_gpl_blocker():
    rec, comm_ok, blockers = evaluate_compliance(["MIT", "GPL-3.0-or-later"])
    assert (rec, comm_ok, blockers) == ("GPL-3.0-only", False, ["GPL-3.0-or-later"])


def test_needs_review():
    assert needs_review(["MIT", "LicenseRef-scancode-unknown", "LicenseRef-scancode-proprietary-license"]) == [
        "LicenseRef-scancode-unknown", "LicenseRef-scancode-proprietary-license"]


def test_license_terms():
    assert license_terms("MIT OR (GPL-2.0-only WITH Classpath-exception-2.0 AND MIT)") == (
        "GPL-2.0-only WITH Classpath-exception-2.0", "MIT")
    assert license_terms(None) == ("(no license found)",)
    assert license_terms("Apache 2.0 (see LICENSE)") == ("Apache 2.0 (see LICENSE)",)


def test_assess_combines_own_code_and_dependencies():
    verdict = assess(["MIT", "LicenseRef-scancode-unknown"], ["GPL-3.0-or-later", "MIT"])
    assert verdict == Verdict("GPL-3.0-only", False, ("GPL-3.0-or-later",), ("LicenseRef-scancode-unknown",))
