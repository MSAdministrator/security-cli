"""Models for threat intelligence feed indicators."""

from __future__ import annotations

from typing import TYPE_CHECKING

from attr import define, field, validators

if TYPE_CHECKING:
    from security_cli.observable import ObservableType


@define
class Indicator:
    """A single threat intelligence indicator from a feed source."""

    value: str = field(validator=validators.instance_of(str))
    type: ObservableType = field()
    source_name: str = field(validator=validators.instance_of(str))
    score: int = field(validator=validators.instance_of(int), default=0)
    tags: list[str] = field(factory=list, validator=validators.instance_of(list))

    def to_dict(self) -> dict:
        return {
            "value": self.value,
            "type": self.type.value,
            "source": self.source_name,
            "score": self.score,
            "tags": self.tags,
        }
