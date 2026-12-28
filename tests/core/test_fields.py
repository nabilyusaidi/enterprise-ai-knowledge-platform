import pytest
from pydantic import ValidationError

from knowledge_platform.core import FieldCheckError, FieldList, FieldSpec, FieldType

FIELDS = FieldList(
    specs=(
        FieldSpec(
            name="source_ip",
            type=FieldType.IP,
            description="Address it came from",
            filterable=True,
        ),
        FieldSpec(
            name="rule_level", type=FieldType.INTEGER, description="0 to 15", filterable=True
        ),
        FieldSpec(name="score", type=FieldType.NUMBER, description="Score"),
        FieldSpec(name="is_test", type=FieldType.BOOLEAN, description="Made by a test"),
        FieldSpec(name="first_seen", type=FieldType.DATETIME, description="First time seen"),
        FieldSpec(name="rule_groups", type=FieldType.TEXT_LIST, description="Rule groups"),
        FieldSpec(name="full_log", type=FieldType.TEXT, description="Original log line"),
    )
)


def test_valid_fields_pass() -> None:
    FIELDS.check(
        {
            "source_ip": "2001:db8::1",
            "rule_level": 5,
            "score": 3,
            "is_test": False,
            "first_seen": "2026-12-24T03:00:00+08:00",
            "rule_groups": ("sshd",),
            "full_log": "Failed password for root",
        }
    )


def test_missing_fields_are_allowed() -> None:
    FIELDS.check({"rule_level": 5})


def test_filterable_lists_only_marked_fields() -> None:
    assert [spec.name for spec in FIELDS.filterable] == ["source_ip", "rule_level"]


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("source_ip", "not-an-address"),
        ("source_ip", 3405803783),
        ("source_ip", "fe80::1%eth0"),
        ("source_ip", "2001:DB8:0:0::1"),
        ("rule_level", "5"),
        ("rule_level", True),
        ("rule_level", 5.0),
        ("score", True),
        ("score", float("nan")),
        ("is_test", 1),
        ("first_seen", "yesterday"),
        ("first_seen", "2026-12-24T03:00:00"),
        ("first_seen", "2026-12-24x03:00:00+08:00"),
        ("first_seen", "2026-13-24T03:00:00+08:00"),
        # PostgreSQL cannot read a time zone this large.
        ("first_seen", "2026-12-24T03:00:00+16:00"),
        ("rule_groups", "sshd"),
        ("rule_groups", (1, 2)),
        ("full_log", 7),
    ],
)
def test_wrong_type_is_reported_by_field_name(name: str, value: object) -> None:
    with pytest.raises(FieldCheckError) as caught:
        FIELDS.check({name: value})  # type: ignore[dict-item]

    assert list(caught.value.problems) == [name]


def test_undeclared_field_is_reported() -> None:
    with pytest.raises(FieldCheckError, match="surprise"):
        FIELDS.check({"surprise": "x"})


def test_every_problem_is_reported_without_the_value() -> None:
    with pytest.raises(FieldCheckError) as caught:
        FIELDS.check({"source_ip": "secret-value", "rule_level": "secret-value"})

    assert set(caught.value.problems) == {"source_ip", "rule_level"}
    assert "secret-value" not in str(caught.value)


def test_duplicate_names_are_rejected() -> None:
    spec = FieldSpec(name="rule_level", type=FieldType.INTEGER, description="0 to 15")

    with pytest.raises(ValidationError, match="rule_level"):
        FieldList(specs=(spec, spec))


@pytest.mark.parametrize("name", ["", "Rule", "data.srcip", "rule level", "1st", "x'; DROP"])
def test_field_names_are_lower_snake_case(name: str) -> None:
    with pytest.raises(ValidationError):
        FieldSpec(name=name, type=FieldType.TEXT, description="Any")


def test_undeclared_name_cannot_add_lines_to_a_log() -> None:
    with pytest.raises(FieldCheckError) as caught:
        FIELDS.check({"bad\nname": 1})

    assert "\n" not in str(caught.value)
