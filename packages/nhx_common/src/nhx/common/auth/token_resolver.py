# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Literal

from nemo_helix_plugin.auth.types import ResolvedTokenKind as PublicResolvedTokenKind
from nhx.common.config import AuthConfig

from .broker_tokens import is_broker_access_token_candidate, validate_broker_access_token
from .jwt import JWTValidator
from .models import Principal
from .token_claims import SUBJECT_ALIASES_CLAIM, TokenClaims

ResolvedTokenKind = PublicResolvedTokenKind | Literal["helix_user_access_token"]


def _identity_aliases(subject: str, email: str | None) -> list[str]:
    aliases = [subject]
    if email and email not in aliases:
        aliases.append(email)
    return aliases


def _delegated_subject_aliases(claims: TokenClaims) -> list[str]:
    aliases = _identity_aliases(claims.subject, claims.email)
    stored = claims.raw_claims.get(SUBJECT_ALIASES_CLAIM)
    if isinstance(stored, list):
        aliases.extend(alias for alias in stored if isinstance(alias, str) and alias and alias not in aliases)
    return aliases


def _direct_principal_from_claims(claims: TokenClaims) -> Principal:
    return Principal(
        id=claims.subject,
        email=claims.email,
        groups=claims.groups,
        authz_aliases=_identity_aliases(claims.subject, claims.email),
    )


def _workload_access_principal_from_claims(claims: TokenClaims) -> Principal:
    if claims.actor is None:
        account_id = claims.raw_claims.get("nhx_actor_account_id")
        aliases = claims.raw_claims.get("nhx_actor_aliases")
        if (
            isinstance(account_id, str)
            and account_id
            and isinstance(aliases, list)
            and all(isinstance(alias, str) for alias in aliases)
        ):
            return Principal(
                id=claims.subject,
                account_id=account_id,
                email=claims.email,
                groups=claims.groups,
                authz_aliases=[alias for alias in aliases if isinstance(alias, str)],
            )
        return _direct_principal_from_claims(claims)
    return Principal(
        verified_workload_delegation=True,
        id=claims.actor.subject,
        groups=claims.actor.groups,
        authz_aliases=[claims.actor.subject],
        on_behalf_of=claims.subject,
        on_behalf_of_email=claims.email,
        on_behalf_of_groups=claims.groups,
        on_behalf_of_authz_aliases=_delegated_subject_aliases(claims),
    )


@dataclass(frozen=True)
class ResolvedBearerToken:
    claims: TokenClaims
    token_kind: ResolvedTokenKind

    @property
    def principal(self) -> Principal:
        if self.token_kind in ("helix_user_access_token", "workload_access_token"):
            return _workload_access_principal_from_claims(self.claims)
        return _direct_principal_from_claims(self.claims)

    @property
    def scopes(self) -> list[str]:
        return self.claims.scopes

    def principal_headers(self) -> dict[str, str]:
        headers = self.principal.get_headers()
        if self.scopes:
            headers["X-NHX-Scopes"] = " ".join(self.scopes)
        return headers


ExtraBearerTokenResolver = Callable[[str], Awaitable[ResolvedBearerToken | None]]


async def resolve_bearer_token(
    config: AuthConfig,
    token: str,
    *,
    jwt_validator: JWTValidator | None = None,
    extra_resolvers: Sequence[ExtraBearerTokenResolver] = (),
    skip_access_key_check: bool = False,
) -> ResolvedBearerToken | None:
    if is_broker_access_token_candidate(token):
        claims = await validate_broker_access_token(config, token)
        if claims is None:
            return None
        return ResolvedBearerToken(claims=claims, token_kind="helix_user_access_token")

    if config.access_keys.enabled and not skip_access_key_check:
        from .access_keys import is_access_key_token_candidate, validate_access_key_token

        access_key_claims = await validate_access_key_token(config, token)
        if access_key_claims is not None:
            return ResolvedBearerToken(claims=access_key_claims, token_kind="access_key")
        # validate_access_key_token returns None both for tokens that are not access keys and for
        # access keys that fail validation (bad signature, expired, wrong issuer). Only the former
        # should fall through to the workload and OIDC resolvers; a failed access key is rejected
        # here rather than spending their IdP round-trips on a token that can only be refused.
        if is_access_key_token_candidate(token):
            return None

    for extra_resolver in extra_resolvers:
        resolved = await extra_resolver(token)
        if resolved is not None:
            return resolved

    public = config.oidc.public_client
    confidential = config.oidc.confidential_client
    if (public is not None and public.server_side_sessions) or (public is None and confidential is not None):
        return None
    if not config.oidc.enabled and not config.allow_unsigned_jwt:
        return None

    validator = jwt_validator or JWTValidator(config)
    if public is not None and public.bearer_token_source == "id_token":
        claims = await validator.validate_direct_id_token(token, client_id=public.client_id)
        return ResolvedBearerToken(claims=claims, token_kind="oidc_access_token") if claims is not None else None

    oidc_claims = await validator.validate_token(token)
    if oidc_claims is None:
        return None
    if public is not None and (
        "nonce" in oidc_claims.raw_claims
        or oidc_claims.raw_claims.get("token_use") == "id"
        or oidc_claims.raw_claims.get("typ") == "ID"
    ):
        return None
    if confidential is not None and public is not None:
        client_claims = [
            oidc_claims.raw_claims[name] for name in ("client_id", "azp", "appid") if name in oidc_claims.raw_claims
        ]
        if not client_claims or any(claim != public.client_id for claim in client_claims):
            return None
    return ResolvedBearerToken(claims=oidc_claims, token_kind="oidc_access_token")
