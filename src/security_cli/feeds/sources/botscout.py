import ipaddress

import requests

from security_cli.feeds.base import OpenSourceFeedSource
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import register_feed
from security_cli.observable import ObservableType


@register_feed("botscout")
class BotScout(OpenSourceFeedSource):
    """BotScout IP addresses from FireHOL blocklist-ipsets."""

    def __init__(self) -> None:
        super().__init__(
            name="botscout",
            description="BotScout",
            supported_types=[ObservableType.IPV4],
            repo_name="firehol/blocklist-ipsets",
            path="botscout_1d.ipset",
            branch="master",
        )

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        indicators: list[Indicator] = []
        for line in response.text.splitlines():
            if line.startswith("#") or not line.strip():
                continue
            if "/" in line:
                try:
                    network = ipaddress.ip_network(line.strip(), strict=False)
                except ValueError:
                    continue
                for ip in network:
                    indicators.append(
                        Indicator(value=str(ip), type=ObservableType.IPV4, source_name=self.name, score=100)
                    )
            else:
                try:
                    indicators.append(
                        Indicator(value=line, type=ObservableType.IPV4, source_name=self.name, score=100)
                    )
                except Exception:
                    continue
        return indicators
