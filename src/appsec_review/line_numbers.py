"""Line numbers in text that a model or the target wrote."""
from __future__ import annotations


def line_number(digits: str) -> int:
    """The number, cut to more digits than the lines of any file need: ``int`` refuses thousands of them."""
    return int(digits[:12])
