import requests

from security_cli.feeds.base import OpenSourceFeedSource
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import register_feed
from security_cli.observable import ObservableType


@register_feed("phishingdatabaselinks")
class PhishingDatabaseLinks(OpenSourceFeedSource):
    """Phishing.Database — active phishing URLs."""

    def __init__(self) -> None:
        super().__init__(
            name="phishingdatabaselinks",
            description="PhishingDatabaseLinks",
            supported_types=[ObservableType.URL],
            repo_name="Phishing-Database/Phishing.Database",
            path="phishing-links-ACTIVE.txt",
            branch="master",
        )

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        indicators: list[Indicator] = []
        for line in response.text.splitlines():
            if line.startswith("#") or not line.strip():
                continue
            try:
                indicators.append(
                    Indicator(value=line, type=ObservableType.URL, source_name=self.name, score=100)
                )
            except Exception:
                continue
        return indicators
