import requests

from security_cli.feeds.base import OpenSourceFeedSource
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import register_feed
from security_cli.observable import ObservableType


@register_feed("alienvault")
class AlienVault(OpenSourceFeedSource):
    """AlienVault IP reputation database."""

    BASE_URL: str = "https://reputation.alienvault.com"

    def __init__(self) -> None:
        super().__init__(
            name="alienvault",
            description="AlienVault IP Reputation Database",
            supported_types=[ObservableType.IPV4],
            path="reputation.generic",
        )

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        indicators: list[Indicator] = []
        for line in response.text.splitlines():
            if line.startswith("#") or not line.strip():
                continue
            if " # " in line:
                reason = line.split(" # ")[1].split()[0].lower()
                if reason == "scanning":
                    continue
                try:
                    indicators.append(
                        Indicator(value=line.split(" # ")[0], type=ObservableType.IPV4, source_name=self.name, score=100)
                    )
                except Exception:
                    continue
        return indicators
