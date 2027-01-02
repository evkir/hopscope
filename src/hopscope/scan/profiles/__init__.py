"""The profiles hopscope can scan with, by name."""

from __future__ import annotations

from hopscope.scan.profiles.base import Credential, Outcome, Profile, Resource
from hopscope.scan.profiles.contextforge import CONTEXTFORGE
from hopscope.scan.profiles.contextforge_a2a import CONTEXTFORGE_A2A
from hopscope.scan.profiles.paperclip import PAPERCLIP

PROFILES: dict[str, Profile] = {CONTEXTFORGE.name: CONTEXTFORGE,
                                CONTEXTFORGE_A2A.name: CONTEXTFORGE_A2A,
                                PAPERCLIP.name: PAPERCLIP}

__all__ = ["CONTEXTFORGE", "CONTEXTFORGE_A2A", "PAPERCLIP", "PROFILES", "Credential", "Outcome",
           "Profile", "Resource"]
