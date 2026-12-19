"""Base interface for Jarvis brains (rule-based now, LLM-powered later)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass
class BrainResponse:
    """Structured response returned by any Brain implementation."""

    reply: str
    should_exit: bool = False


class Brain(Protocol):
    """Protocol for pluggable Jarvis brains (RuleBrain, GeminiBrain, OllamaBrain)."""

    def process(self, user_input: str) -> BrainResponse:
        """Process a user utterance and return a BrainResponse."""
        ...
