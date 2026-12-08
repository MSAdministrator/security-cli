import requests

from security_cli.feeds.base import OpenSourceFeedSource
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import register_feed
from security_cli.observable import ObservableType


@register_feed("abuseipdb")
class AbuseIPDB(OpenSourceFeedSource):
    """Aggregated blocklist for AbuseIPDB — most reported IP addresses."""

    def __init__(self) -> None:
        super().__init__(
            name="abuseipdb",
            description="Aggregated Blocklist for AbuseIPDB",
            supported_types=[ObservableType.IPV4],
            repo_name="borestad/blocklist-abuseipdb",
            path="abuseipdb-s100-365d.ipv4",
            branch="main",
        )

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        indicators: list[Indicator] = []
        for line in response.text.splitlines():
            if line.startswith("#") or not line.strip():
                continue
            try:
                indicators.append(
                    Indicator(value=line.split(" ")[0], type=ObservableType.IPV4, source_name=self.name, score=100)
                )
            except Exception:
                continue
        return indicators
