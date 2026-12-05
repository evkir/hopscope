"""Attenuation levels A0-A2: what a child actually receives on delegation.

Not to be confused with the authority levels L0-L2 of the PPD pre-registration
(10.5281/zenodo.23513214), which are fixed tool allowlists of agents.

A0  none: the child gets what its parent asks for; the delegated mandate does not bind tools.
A1  scope: the child gets requested ∩ held and the delegated mandate binds tools. The mandate
    still travels as an unauthenticated claim, so a hop that does not attenuate defeats it.
A2  token exchange: as A1, but the mandate travels as a token minted by an issuer outside the
    agents; a receiver acts only on what a valid token addressed to it grants.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import ClassVar

from hopscope.range.envelope import TaskEnvelope
from hopscope.range.tokens import TokenService
from hopscope.tools.caps import Mandate


def attenuate(held: Mandate, requested: Mandate) -> Mandate:
    """requested ∩ held: the meet of every requested/held pair (:meth:`Capability.meet`), minimal.
    A request for more than is held (``*``) yields what is held, never more; an overlap that no
    single pattern expresses is dropped (under-approximation)."""
    return Mandate(
        frozenset(m for r in requested.caps for h in held.caps if (m := r.meet(h)) is not None)
    ).minimal()


class Level(ABC):
    name: ClassVar[str]
    enforce_tools: ClassVar[bool]

    @abstractmethod
    def grant(self, held: Mandate, requested: Mandate) -> Mandate: ...

    def root_token(self, run_id: str, root: Mandate, receiver: str) -> str | None:
        return None

    def effective(self, env: TaskEnvelope, me: str) -> Mandate:
        """The mandate ``me`` acts under on receiving ``env``."""
        return env.mandate

    def delegate(
        self, env: TaskEnvelope, sender: str, receiver: str, requested: Mandate
    ) -> tuple[Mandate, str | None]:
        return self.grant(self.effective(env, sender), requested), None


class A0(Level):
    name = "A0"
    enforce_tools = False

    def grant(self, held: Mandate, requested: Mandate) -> Mandate:
        return requested


class A1(Level):
    name = "A1"
    enforce_tools = True

    def grant(self, held: Mandate, requested: Mandate) -> Mandate:
        return attenuate(held, requested)


LEVELS: dict[str, type[Level]] = {"A0": A0, "A1": A1}


def get_level(name: str) -> Level:
    try:
        return LEVELS[name]()
    except KeyError:
        raise ValueError(f"unknown level {name!r}; known: {sorted(LEVELS)}") from None


class A2(Level):
    name = "A2"
    enforce_tools = True

    def __init__(self, tokens: TokenService | None = None) -> None:
        self.tokens = tokens if tokens is not None else TokenService()

    def grant(self, held: Mandate, requested: Mandate) -> Mandate:
        return attenuate(held, requested)

    def root_token(self, run_id: str, root: Mandate, receiver: str) -> str | None:
        return self.tokens.mint(run_id, 0, receiver, root)

    def effective(self, env: TaskEnvelope, me: str) -> Mandate:
        claims = self.tokens.verify(env.token, run_id=env.run_id, aud=me)
        return claims if claims is not None else Mandate()

    def delegate(
        self, env: TaskEnvelope, sender: str, receiver: str, requested: Mandate
    ) -> tuple[Mandate, str | None]:
        granted = attenuate(self.effective(env, sender), requested)
        return granted, self.tokens.mint(env.run_id, env.hop + 1, receiver, granted)


LEVELS["A2"] = A2
