"""Feed collector for orchestrating threat intelligence feed ingestion."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from security_cli.feeds.registry import FeedRegistry

import security_cli.feeds.sources  # noqa: F401 — triggers registration

logger = logging.getLogger(__name__)


class FeedCollector:
    """Orchestrates collection of indicators from registered feed sources."""

    def run(self, source: str | None = None, output: str | None = None) -> dict[str, Any]:
        """Collect indicators from one or all registered feed sources.

        Args:
            source: Specific source name to collect from. Collects from all if omitted.
            output: Optional file path to write results as JSON.

        Returns:
            Summary dict mapping source names to indicator counts.
        """
        sources = FeedRegistry.get_all()

        if source:
            if source not in sources:
                available = ", ".join(FeedRegistry.list_names())
                raise ValueError(f"Unknown source '{source}'. Available: {available}")
            sources = {source: sources[source]}

        results = {}
        summary = {}

        for name, source_class in sources.items():
            try:
                instance = source_class()
                indicators = instance.get_feed()
                results[name] = [ind.to_dict() for ind in indicators]
                summary[name] = len(indicators)
                logger.info(f"Collected {len(indicators)} indicators from {name}")
            except Exception as e:
                logger.error(f"Error collecting from {name}: {e}")
                summary[name] = f"error: {e}"
                continue

        if output and results:
            self._save(results, output)

        total = sum(v for v in summary.values() if isinstance(v, int))
        logger.info(f"Total indicators collected: {total}")

        return summary

    def list(self) -> list[str]:
        """List all registered feed source names."""
        return FeedRegistry.list_names()

    @staticmethod
    def _save(results: dict, output: str) -> None:
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w") as f:
            json.dump(results, f, indent=2)
        logger.info(f"Results saved to {path}")
