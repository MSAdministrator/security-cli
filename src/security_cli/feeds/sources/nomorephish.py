import requests

from security_cli.feeds.base import OpenSourceFeedSource
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import register_feed
from security_cli.observable import ObservableType


@register_feed("nomorephish")
class NoMorePhish(OpenSourceFeedSource):
    """NoMorePhish Tycoon2FA malicious domains."""

    def __init__(self) -> None:
        super().__init__(
            name="nomorephish",
            description="NoMorePhish Tycoon2FA Domains",
            supported_types=[ObservableType.DOMAIN],
            repo_name="NoMorePhish/Tycoon2FADomains",
            path="MaliciousDomains",
            branch="main",
        )

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        indicators: list[Indicator] = []
        for line in response.text.splitlines():
            if line.startswith("#") or not line.strip():
                continue
            try:
                indicators.append(
                    Indicator(value=line, type=ObservableType.DOMAIN, source_name=self.name, score=100, tags=["tycoon2fa"])
                )
            except Exception:
                continue
        return indicators
