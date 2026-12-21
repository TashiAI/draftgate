from __future__ import annotations

from typing import Any

import pytest

from draftgate import policy
from draftgate.models import DraftFields
from draftgate.policy import Code, Denial


@pytest.mark.parametrize(
    "key",
    [
        "owner",
        "Owner",
        "OWNER",
        "due_date",
        "due-date",
        "dueDate",
        "DueDate",
        "due date",
        "status",
        "Status",
        "STATUS",
        "o_w_n_e_r",
    ],
)
def test_forbidden_key_variants_are_detected(key: str) -> None:
    assert policy.find_forbidden_keys({key: "x"}) == [key]


def test_forbidden_keys_found_when_nested() -> None:
    payload = {"title": "ok", "meta": {"inner": [{"Status": "done"}]}, "labels": ["a"]}
    assert policy.find_forbidden_keys(payload) == ["meta.inner[0].Status"]


def test_non_forbidden_keys_pass() -> None:
    assert policy.find_forbidden_keys({"title": "t", "description": "owner status due_date"}) == []


def test_validate_fields_denies_forbidden_before_schema_validation() -> None:
    result = policy.validate_fields({"title": "t", "owner": "someone"})
    assert isinstance(result, Denial)
    assert result.code == Code.FORBIDDEN_FIELD
    assert result.fields == ("owner",)


def test_validate_fields_rejects_unknown_keys() -> None:
    result = policy.validate_fields({"title": "t", "priority": "high"})
    assert isinstance(result, Denial)
    assert result.code == Code.INVALID_PAYLOAD


def test_validate_fields_never_echoes_submitted_values() -> None:
    marker = "do-not-echo-me"
    result = policy.validate_fields({"title": "", "labels": [marker]})
    assert isinstance(result, Denial)
    assert marker not in repr(result)


@pytest.mark.parametrize("bad", [None, [], "title", 5, [{"title": "t"}]])
def test_validate_fields_requires_an_object(bad: Any) -> None:
    result = policy.validate_fields(bad)
    assert isinstance(result, Denial)
    assert result.code == Code.INVALID_PAYLOAD


def test_validate_fields_accepts_and_normalises() -> None:
    result = policy.validate_fields({"labels": ["b", "a", "a"], "title": "T"})
    assert isinstance(result, DraftFields)
    assert result.to_patch() == {"title": "T", "labels": ["a", "b"]}


def test_forbidden_fields_constant_is_exactly_the_locked_set() -> None:
    assert frozenset({"owner", "due_date", "status"}) == policy.FORBIDDEN_FIELDS
    assert isinstance(policy.FORBIDDEN_FIELDS, frozenset)  # immutable
    assert set(policy.AGENT_WRITABLE_COLUMNS) == {"title", "description", "labels"}


def test_content_hash_is_stable_and_sensitive() -> None:
    base = policy.content_hash("itm-001", 1, {"title": "A"}, "why")
    assert base == policy.content_hash("itm-001", 1, {"title": "A"}, "why")
    assert len(base) == 64
    assert base != policy.content_hash("itm-001", 2, {"title": "A"}, "why")
    assert base != policy.content_hash("itm-002", 1, {"title": "A"}, "why")
    assert base != policy.content_hash("itm-001", 1, {"title": "B"}, "why")
    assert base != policy.content_hash("itm-001", 1, {"title": "A"}, "why2")


def test_content_hash_ignores_key_order() -> None:
    a = policy.content_hash("i", 1, {"title": "A", "labels": ["x"]}, "r")
    b = policy.content_hash("i", 1, {"labels": ["x"], "title": "A"}, "r")
    assert a == b


@pytest.mark.parametrize("value", ["", "ITM-1", "../x", "a b", "x" * 41, None, 3])
def test_item_id_validation_rejects(value: Any) -> None:
    assert isinstance(policy.validate_item_id(value), Denial)


@pytest.mark.parametrize("value", [0, -1, True, "1", 1.5, None])
def test_base_version_validation_rejects(value: Any) -> None:
    assert isinstance(policy.validate_base_version(value), Denial)


def test_quota() -> None:
    assert policy.check_quota(0, 0) is None
    denial = policy.check_quota(policy.MAX_PENDING_PER_ITEM, 0)
    assert denial is not None
    assert denial.code == Code.QUOTA_EXCEEDED
    assert policy.check_quota(0, policy.MAX_PENDING_TOTAL) is not None


def test_clamp_limit() -> None:
    assert policy.clamp_limit(None) == 50
    assert policy.clamp_limit(10_000) == policy.MAX_LIST_LIMIT
    assert policy.clamp_limit(0) == 1
    assert policy.clamp_limit(True) == 50
