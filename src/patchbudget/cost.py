"""LLM cost math, written from scratch for this project.

Cost is always input tokens times input price plus output tokens
times output price, divided by one million, using a dated price
table. Token counts are estimated from text length at four
characters per token and labelled as estimates; the price table
carries the date it was checked, because prices change.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import cast

from .schemas import CostEstimate

CHARS_PER_TOKEN = 4


def estimate_tokens(text: str) -> int:
    """Estimate tokens from text length. Four characters per token."""
    if not text:
        return 0
    return max(1, len(text) // CHARS_PER_TOKEN)


def load_price_table(path: Path) -> dict[str, object]:
    """Load the dated price table, or an empty table if it is missing."""
    if not path.exists():
        return {"checked": "unknown", "models": {}}
    return cast(dict[str, object], json.loads(path.read_text(encoding="utf-8")))


def estimate_cost(
    input_text: str,
    output_text: str,
    model: str,
    price_table_path: Path,
) -> CostEstimate:
    """Price one LLM call from its input and output text."""
    table = load_price_table(price_table_path)
    models = table.get("models", {})
    prices = models.get(model, {}) if isinstance(models, dict) else {}
    input_price = float(prices.get("input_per_1m", 0.0))
    output_price = float(prices.get("output_per_1m", 0.0))
    input_tokens = estimate_tokens(input_text)
    output_tokens = estimate_tokens(output_text)
    cost = (input_tokens * input_price + output_tokens * output_price) / 1_000_000
    checked = str(table.get("checked", "unknown"))
    return CostEstimate(
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        model=model,
        cost_usd=round(cost, 6),
        price_table_checked=checked,
    )
