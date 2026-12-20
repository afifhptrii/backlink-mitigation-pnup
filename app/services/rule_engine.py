from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RuleDefinition:
    rule_code: str
    condition_key: str
    condition_value: bool
    action_type: str
    action_description: str
    priority: int


# Selaras dengan seed tabel `rules` di database/init.sql (prioritas 1 = tertinggi)
DEFAULT_RULES: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        rule_code="R01",
        condition_key="is_hidden",
        condition_value=True,
        action_type="remove_css_or_element",
        action_description="Menghapus atribut CSS yang menyembunyikan backlink atau menghapus elemen backlink.",
        priority=1,
    ),
    RuleDefinition(
        rule_code="R02",
        condition_key="is_offscreen",
        condition_value=True,
        action_type="fix_or_remove_offscreen",
        action_description="Menghapus atau memperbaiki posisi elemen yang berada di luar area tampilan.",
        priority=2,
    ),
    RuleDefinition(
        rule_code="R03",
        condition_key="is_tiny",
        condition_value=True,
        action_type="resize_or_remove_tiny",
        action_description="Mengubah ukuran elemen atau menghapus backlink apabila teridentifikasi sebagai spam.",
        priority=3,
    ),
    RuleDefinition(
        rule_code="R04",
        condition_key="has_keyword",
        condition_value=True,
        action_type="remove_spam_keyword_link",
        action_description="Menghapus backlink yang mengandung kata kunci spam.",
        priority=4,
    ),
    RuleDefinition(
        rule_code="R05",
        condition_key="is_external",
        condition_value=True,
        action_type="remove_external_spam_link",
        action_description="Menghapus tautan menuju domain eksternal yang teridentifikasi sebagai backlink spam.",
        priority=5,
    ),
)


class RuleEngine:
    def __init__(self, rules: list[RuleDefinition] | tuple[RuleDefinition, ...] | None = None) -> None:
        source = rules if rules is not None else DEFAULT_RULES
        self.rules = sorted(source, key=lambda r: r.priority)

    @classmethod
    def from_db_rows(cls, rows: list[dict[str, Any]]) -> "RuleEngine":
        parsed: list[RuleDefinition] = []
        for row in rows:
            if not row.get("is_active", True):
                continue
            cond_val = str(row.get("condition_value", "true")).strip().lower() in {"1", "true", "yes"}
            parsed.append(
                RuleDefinition(
                    rule_code=str(row["rule_code"]),
                    condition_key=str(row["condition_key"]),
                    condition_value=cond_val,
                    action_type=str(row["action_type"]),
                    action_description=str(row["action_description"]),
                    priority=int(row["priority"]),
                )
            )
        return cls(parsed)

    def evaluate(self, features: dict[str, Any], prediction: dict[str, Any]) -> dict[str, Any] | None:
        """Menjalankan forward chaining untuk tautan yang diprediksi spam."""
        if prediction.get("label") != "spam":
            return None

        matched: list[RuleDefinition] = []
        for rule in self.rules:
            raw_val = features.get(rule.condition_key)
            if raw_val is None:
                continue
            if bool(int(raw_val)) == rule.condition_value:
                matched.append(rule)

        if not matched:
            return {
                "primary_rule": None,
                "matched_rules": [],
                "action_type": "manual_review",
                "reason": "Prediksi spam tanpa kecocokan aturan aktif; perlu pemeriksaan manual.",
            }

        primary = matched[0]
        return {
            "primary_rule": primary,
            "matched_rules": matched,
            "action_type": primary.action_type,
            "reason": ", ".join(f"{r.rule_code}:{r.condition_key}" for r in matched),
        }