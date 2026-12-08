import requests

from security_cli.feeds.base import OpenSourceFeedSource
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import register_feed
from security_cli.observable import ObservableType


@register_feed("phishingdatabasedomains")
class PhishingDatabaseDomains(OpenSourceFeedSource):
    """Phishing.Database — active phishing domains."""

    def __init__(self) -> None:
        super().__init__(
            name="phishingdatabasedomains",
            description="PhishingDatabaseDomains",
            supported_types=[ObservableType.DOMAIN],
            repo_name="Phishing-Database/Phishing.Database",
            path="phishing-domains-ACTIVE.txt",
            branch="master",
        )

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        indicators: list[Indicator] = []
        for line in response.text.splitlines():
            if line.startswith("#") or not line.strip():
                continue
            try:
                indicators.append(
                    Indicator(value=line, type=ObservableType.DOMAIN, source_name=self.name, score=100)
                )
            except Exception:
                continue
        return indicators
