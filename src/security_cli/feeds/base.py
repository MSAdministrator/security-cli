"""Base classes for threat intelligence feed sources."""

from __future__ import annotations

import abc
from typing import Any

import requests

from security_cli.feeds.models import Indicator


class FeedUnavailableError(Exception):
    """A feed answered, but not with its data -- a block page, challenge or login wall."""


class FeedSource(abc.ABC):
    """Base class for all feed sources."""

    name: str
    description: str
    supported_types: list

    def __init__(self) -> None:
        self._session = requests.Session()

    @abc.abstractmethod
    def _get_url(self) -> str:
        raise NotImplementedError

    def _get_headers(self) -> dict[str, str]:
        return {}

    def _request(self, url: str | None = None, **kwargs: Any) -> requests.Response:
        target_url = url or self._get_url()
        response = self._session.request(
            method="GET",
            url=target_url,
            headers=self._get_headers(),
            **kwargs,
        )
        response.raise_for_status()
        return response

    @abc.abstractmethod
    def parse_response(self, response: requests.Response) -> list[Indicator]:
        raise NotImplementedError

    def get_feed(self) -> list[Indicator]:
        response = self._request()
        return self.parse_response(response)


class OpenSourceFeedSource(FeedSource):
    """Base class for open source (public) feed sources.

    Supports GitHub raw content URLs and custom BASE_URL overrides.
    """

    BASE_URL: str | None = None
    CUSTOM_USER_AGENT: str | None = None

    def __init__(
        self,
        name: str,
        description: str,
        supported_types: list,
        repo_name: str = "",
        path: str = "",
        branch: str = "main",
    ) -> None:
        super().__init__()
        self.name = name
        self.description = description
        self.supported_types = supported_types
        self.repo_name = repo_name
        self.path = path
        self.branch = branch
        self._base_repo_url = "https://raw.githubusercontent.com"

    def _get_url(self) -> str:
        if self.BASE_URL:
            if self.path:
                return f"{self.BASE_URL}/{self.path}"
            return self.BASE_URL
        return f"{self._base_repo_url}/{self.repo_name}/refs/heads/{self.branch}/{self.path}"

    def _get_headers(self) -> dict[str, str]:
        if self.CUSTOM_USER_AGENT:
            return {"User-Agent": self.CUSTOM_USER_AGENT}
        return {}
