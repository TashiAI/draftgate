from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from draftgate.models import DraftFields, ErrorInfo, ToolResult


def test_draftfields_has_no_protected_attributes() -> None:
    assert set(DraftFields.model_fields) == {"title", "description", "labels"}


@pytest.mark.parametrize("extra", ["owner", "due_date", "status", "anything"])
def test_draftfields_forbids_extra(extra: str) -> None:
    with pytest.raises(ValidationError):
        DraftFields.model_validate({"title": "t", extra: "x"})


def test_draftfields_is_strict_about_types() -> None:
    with pytest.raises(ValidationError):
        DraftFields.model_validate({"title": 5})
    with pytest.raises(ValidationError):
        DraftFields.model_validate({"labels": "a"})


def test_draftfields_requires_something() -> None:
    with pytest.raises(ValidationError):
        DraftFields.model_validate({})


@pytest.mark.parametrize(
    "payload",
    [
        {"title": "x" * 121},
        {"title": ""},
        {"description": "x" * 4001},
        {"title": "bad\x00char"},
        {"labels": ["UPPER"]},
        {"labels": ["has space"]},
        {"labels": [f"l{i}" for i in range(11)]},
    ],
)
def test_draftfields_rejects_bad_values(payload: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        DraftFields.model_validate(payload)


def test_draftfields_allows_newlines_and_tabs() -> None:
    assert DraftFields.model_validate({"description": "a\nb\tc"}).description == "a\nb\tc"


def test_tool_result_forbids_extra() -> None:
    with pytest.raises(ValidationError):
        ToolResult.model_validate({"ok": True, "owner": "x"})
    assert ToolResult(ok=False, error=ErrorInfo(code="X", message="m")).error is not None
