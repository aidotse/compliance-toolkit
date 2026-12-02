"""Classify SPDX license expressions by how restrictive they are.

"A OR B" lets the user choose, so it takes the least restrictive rank; "A AND B" means both
apply, so it takes the most restrictive one. Single licenses are ranked from the category in
ScanCode's license database, which also covers the LicenseRef-scancode-* ids.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from enum import IntEnum
from functools import cache

from license_expression import ExpressionError, LicenseSymbol, Licensing


class Rank(IntEnum):
    PERMISSIVE = 0
    WEAK_COPYLEFT = 1
    REVIEW = 2
    STRONG_COPYLEFT = 3
    NETWORK_COPYLEFT = 4
    PROPRIETARY = 5

    @property
    def label(self) -> str:
        return RANK_LABELS[self]


RANK_LABELS = {
    Rank.PERMISSIVE: "permissive",
    Rank.WEAK_COPYLEFT: "weak copyleft",
    Rank.REVIEW: "needs review",
    Rank.STRONG_COPYLEFT: "strong copyleft",
    Rank.NETWORK_COPYLEFT: "network copyleft",
    Rank.PROPRIETARY: "proprietary/commercial",
}

CATEGORY_RANKS = {
    "Permissive": Rank.PERMISSIVE,
    "Public Domain": Rank.PERMISSIVE,
    "Copyleft Limited": Rank.WEAK_COPYLEFT,
    "Copyleft": Rank.STRONG_COPYLEFT,
    "Commercial": Rank.PROPRIETARY,
}

NETWORK_COPYLEFT_PREFIXES = ("agpl-", "mongodb-sspl-")
# Catch-all keys such as "other-copyleft" only say a text resembles a license type.
GENERIC_PREFIXES = ("other-",)
BLOCKING_RANKS = (Rank.STRONG_COPYLEFT, Rank.NETWORK_COPYLEFT)
NO_LICENSE = "(no license found)"

_LICENSING = Licensing()


@dataclass(frozen=True)
class Verdict:
    recommendation: str
    commercial_ok: bool
    blockers: tuple[str, ...]
    review: tuple[str, ...]


@cache
def _license_db() -> dict:
    from licensedcode.cache import get_licenses_db

    return get_licenses_db()


@cache
def _spdx_to_scancode_key() -> dict[str, str]:
    mapping = {}
    for lic in _license_db().values():
        for spdx_id in [lic.spdx_license_key, *(lic.other_spdx_license_keys or [])]:
            if spdx_id:
                mapping.setdefault(spdx_id.lower(), lic.key)
    return mapping


@cache
def license_rank(license_id: str) -> Rank:
    """Rank of one license id: an SPDX id, a LicenseRef-scancode-* id or a ScanCode key."""
    key = _spdx_to_scancode_key().get(license_id.lower(), license_id.lower())
    lic = _license_db().get(key)
    if lic is None or key.startswith(GENERIC_PREFIXES):
        return Rank.REVIEW
    if key.startswith(NETWORK_COPYLEFT_PREFIXES):
        return Rank.NETWORK_COPYLEFT
    return CATEGORY_RANKS.get(lic.category, Rank.REVIEW)


def _is_license_with_exception(node) -> bool:
    return getattr(node, "exception_symbol", None) is not None


def _node_rank(node) -> Rank:
    if _is_license_with_exception(node):
        # Linking exceptions (GCC runtime, Classpath) reduce strong copyleft to weak copyleft.
        base = license_rank(node.license_symbol.key)
        if base == Rank.STRONG_COPYLEFT and license_rank(node.exception_symbol.key) <= Rank.WEAK_COPYLEFT:
            return Rank.WEAK_COPYLEFT
        return base
    if isinstance(node, LicenseSymbol):
        return license_rank(node.key)
    ranks = [_node_rank(arg) for arg in node.args]
    return min(ranks) if isinstance(node, _LICENSING.OR) else max(ranks)


@cache
def expression_rank(expression: str | None) -> Rank:
    """Empty or unparseable expressions need review."""
    if not expression:
        return Rank.REVIEW
    try:
        tree = _LICENSING.parse(expression)
    except ExpressionError:
        return Rank.REVIEW
    return Rank.REVIEW if tree is None else _node_rank(tree)


def _leaves(node):
    if _is_license_with_exception(node) or isinstance(node, LicenseSymbol):
        yield str(node)
    else:
        for arg in node.args:
            yield from _leaves(arg)


@cache
def license_terms(expression: str | None) -> tuple[str, ...]:
    """The individual licenses in an expression; "X WITH exception" stays one term."""
    if not expression:
        return (NO_LICENSE,)
    try:
        tree = _LICENSING.parse(expression)
    except ExpressionError:
        return (expression,)
    return tuple(sorted(set(_leaves(tree)))) if tree is not None else (NO_LICENSE,)


def is_unknown(term: str) -> bool:
    return expression_rank(term) == Rank.REVIEW


def evaluate_compliance(expressions: Iterable[str]) -> tuple[str, bool, list[str]]:
    """Return (recommended SPDX id, commercial release possible, blocking expressions)."""
    ranks = {expression: expression_rank(expression) for expression in expressions}
    blockers = [expression for expression, rank in ranks.items() if rank in BLOCKING_RANKS]
    if Rank.NETWORK_COPYLEFT in ranks.values():
        return "AGPL-3.0-only", False, blockers
    if Rank.STRONG_COPYLEFT in ranks.values():
        return "GPL-3.0-only", False, blockers
    return "Apache-2.0", True, blockers


def needs_review(expressions: Iterable[str]) -> list[str]:
    """Expressions that must be read by a person: unknown, vague or proprietary."""
    return [e for e in expressions if expression_rank(e) in (Rank.REVIEW, Rank.PROPRIETARY)]


def assess(own_expressions: Iterable[str], dependency_expressions: Iterable[str]) -> Verdict:
    own = sorted(set(own_expressions))
    recommendation, commercial_ok, blockers = evaluate_compliance(
        own + sorted(set(dependency_expressions) - set(own)))
    return Verdict(recommendation, commercial_ok, tuple(sorted(blockers)), tuple(needs_review(own)))
