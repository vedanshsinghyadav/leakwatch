"""Shannon entropy calculations and placeholder secret heuristics."""

from __future__ import annotations

import math
import re
from collections import Counter

_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "example",
    "changeme",
    "dummy",
    "test_key",
    "test_secret",
    "your_",
    "your-",
    "placeholder",
    "xxxx",
    "0000",
    "123456",
    "replace_me",
    "replace-with",
    "insert_here",
    "sample_key",
    "fake_key",
    "mock_key",
    "todo_",
)

_TEMPLATE_RE = re.compile(r"^(?:\$\{[^}]+\}|\{\{[^}]+\}\}|<[^>]+>)$")


def shannon_entropy(data: str) -> float:
    """Compute Shannon entropy H(X) = -sum(p_i * log2(p_i)) in bits per character."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def looks_like_placeholder(value: str) -> bool:
    """Return True if a candidate secret appears to be a dummy, sample, or template value."""
    stripped = value.strip()
    if not stripped:
        return True

    if _TEMPLATE_RE.match(stripped):
        return True

    lowered = stripped.lower()
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return True

    unique_chars = set(lowered)
    if len(unique_chars) <= 2 or unique_chars <= {"*", "x", "-"}:
        return True

    return False
