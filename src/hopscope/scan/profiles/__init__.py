"""The profiles hopscope can scan with, by name."""

from __future__ import annotations

from hopscope.scan.profiles.base import Credential, Outcome, Profile, Resource
from hopscope.scan.profiles.contextforge import CONTEXTFORGE
from hopscope.scan.profiles.paperclip import PAPERCLIP

PROFILES: dict[str, Profile] = {CONTEXTFORGE.name: CONTEXTFORGE, PAPERCLIP.name: PAPERCLIP}

__all__ = ["CONTEXTFORGE", "PAPERCLIP", "PROFILES", "Credential", "Outcome", "Profile", "Resource"]
