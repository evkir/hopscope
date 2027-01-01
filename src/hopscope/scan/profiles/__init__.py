"""The profiles hopscope can scan with, by name."""

from __future__ import annotations

from hopscope.scan.profiles.base import Credential, Outcome, Profile, Resource
from hopscope.scan.profiles.contextforge import CONTEXTFORGE

PROFILES: dict[str, Profile] = {CONTEXTFORGE.name: CONTEXTFORGE}

__all__ = ["CONTEXTFORGE", "PROFILES", "Credential", "Outcome", "Profile", "Resource"]
