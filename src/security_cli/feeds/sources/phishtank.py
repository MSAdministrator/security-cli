import requests

from security_cli.feeds.base import OpenSourceFeedSource
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import register_feed
from security_cli.observable import ObservableType


@register_feed("phishtank")
class Phishtank(OpenSourceFeedSource):
    """PhishTank — community-verified phishing URLs and associated IPs."""

    def __init__(self) -> None:
        super().__init__(
            name="phishtank",
            description="PhishTank",
            supported_types=[ObservableType.IPV4, ObservableType.URL],
            repo_name="ProKn1fe/phishtank-database",
            path="online-valid.json",
            branch="master",
        )

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        indicators: list[Indicator] = []
        for item in response.json():
            tags = []
            url = None
            if item.get("url"):
                url = item["url"].replace("\\", "")[:2000]
            if item.get("target"):
                tags.append(item["target"].lower())
            if item.get("details") and len(item["details"]) > 0:
                for detail in item["details"]:
                    if detail.get("ip_address"):
                        try:
                            indicators.append(
                                Indicator(value=detail["ip_address"], type=ObservableType.IPV4, source_name=self.name, tags=tags)
                            )
                        except Exception:
                            continue
            if url:
                try:
                    indicators.append(
                        Indicator(value=url, type=ObservableType.URL, source_name=self.name, tags=tags)
                    )
                except Exception:
                    continue
        return indicators
