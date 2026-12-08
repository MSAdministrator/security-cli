import csv

import pendulum
import requests

from security_cli.feeds.base import OpenSourceFeedSource
from security_cli.feeds.models import Indicator
from security_cli.feeds.registry import register_feed
from security_cli.observable import ObservableType


@register_feed("tweetfeed")
class TweetFeed(OpenSourceFeedSource):
    """TweetFeed — threat indicators extracted from tweets."""

    def __init__(self) -> None:
        now = pendulum.now()
        year, month, today = now.format("YYYY"), now.format("YYYYMM"), now.format("YYYYMMDD")
        super().__init__(
            name="tweetfeed",
            description="TweetFeed",
            supported_types=[ObservableType.URL, ObservableType.DOMAIN, ObservableType.IPV4],
            repo_name="0xDanielLopez/TweetFeed",
            path=f"{year}/{month}/{today}.csv",
            branch="master",
        )

    def parse_response(self, response: requests.Response) -> list[Indicator]:
        indicators: list[Indicator] = []
        # Columns: date, user, type, value, tags, tweet URL.
        reader = csv.reader(response.text.splitlines())
        for row in reader:
            if len(row) < 5:
                continue
            ioc_type, value, tags = row[2], row[3], self._parse_tags(row[4])
            try:
                if ioc_type == "url":
                    indicators.append(Indicator(value=value, type=ObservableType.URL, source_name=self.name, tags=tags))
                elif ioc_type == "domain":
                    indicators.append(Indicator(value=value, type=ObservableType.DOMAIN, source_name=self.name, tags=tags))
                elif ioc_type == "ip":
                    indicators.append(Indicator(value=value, type=ObservableType.IPV4, source_name=self.name, tags=tags))
            except Exception:
                continue
        return indicators

    @staticmethod
    def _parse_tags(tags: str) -> list[str]:
        return [tag.strip() for tag in tags.split("#") if tag.strip()]
