# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

import asyncio
import json
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from threading import Event
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
import respx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from httpx2 import Response as Httpx2Response
from nemo_helix_plugin.config import Runtime
from nhx.common.auth.jwt import JWTValidator
from nhx.common.auth.token_claims import TokenClaims
from nhx.common.auth.token_resolver import resolve_bearer_token
from nhx.common.config import Configuration, HelixConfig, get_auth_config
from nhx.common.config.base import (
    AuthConfig,
    OIDCConfidentialClientConfig,
    OIDCConfig,
    OIDCPublicClientConfig,
    OIDCServerSessionsConfig,
    OIDCTokenSource,
)
from nhx.core.auth.oidc_broker.crypto import client_secret_basic_header, pkce_challenge
from nhx.core.auth.oidc_broker.routes import get_credential_store, get_identity_store, get_login_store
from nhx.core.auth.oidc_broker.store import DBAuthLoginTransaction, LoginRecord, OidcLoginStore
from nhx.core.entities.app.repository import (
    AccountCredentialConflictError,
    AccountCredentialRecord,
    AccountCredentialType,
)
from nhx.core.entities.app.repository.account_identity import AccountIdentityRecord
from nhx.core.entities.app.repository.sqlalchemy.base import Base
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

_CLI_CODE_VERIFIER = "v" * 48
_CLI_CODE_CHALLENGE = pkce_challenge(_CLI_CODE_VERIFIER)
_CLI_STATE = "cli-state-1234567890"
_VALIDATE_PROVIDER_TOKEN = JWTValidator.validate_token


class MemoryLoginStore:
    def __init__(self) -> None:
        self.rows: dict[str, tuple[str, dict[str, str]]] = {}

    async def put(self, kind: str, record_id: str, payload: dict[str, str], ttl_seconds: int) -> None:
        self.rows[record_id] = (kind, dict(payload))

    async def get(self, kind: str, record_id: str) -> LoginRecord | None:
        row = self.rows.get(record_id)
        if row is None or row[0] != kind:
            return None
        return LoginRecord(kind=kind, payload=row[1], expires_at=datetime.now(timezone.utc))

    async def pop(self, kind: str, record_id: str) -> LoginRecord | None:
        record = await self.get(kind, record_id)
        if record is not None:
            del self.rows[record_id]
        return record


class MemoryCredentialStore:
    def __init__(self) -> None:
        self.rows: dict[tuple[AccountCredentialType, str], AccountCredentialRecord] = {}

    async def create(self, **kwargs) -> AccountCredentialRecord:
        handle = kwargs.pop("handle")
        credential_type = kwargs.pop("credential_type")
        subject_account_id = kwargs.pop("subject_account_id", None) or kwargs["owner_account_id"]
        record = AccountCredentialRecord(
            id=f"credential-{len(self.rows) + 1}",
            credential_type=credential_type,
            lookup_hash=f"hash:{handle}",
            subject_account_id=subject_account_id,
            status=kwargs.pop("status", "ACTIVE"),
            issued_at=kwargs.pop("issued_at", None) or datetime.now(timezone.utc),
            last_used_at=None,
            revoked_at=None,
            revoked_by=None,
            db_version=1,
            encrypted_payload=kwargs.pop("encrypted_payload", None),
            **kwargs,
        )
        self.rows[(credential_type, handle)] = record
        return record

    async def get_active(self, credential_type: AccountCredentialType, handle: str) -> AccountCredentialRecord | None:
        record = self.rows.get((credential_type, handle))
        if record is None or record.status not in ("ACTIVE", "ROTATING"):
            return None
        return record

    async def consume_active(
        self, credential_type: AccountCredentialType, handle: str
    ) -> AccountCredentialRecord | None:
        record = await self.get_active(credential_type, handle)
        if record is not None:
            del self.rows[(credential_type, handle)]
        return record

    async def update(self, record: AccountCredentialRecord) -> AccountCredentialRecord:
        for key, current in self.rows.items():
            if current.id == record.id and current.db_version == record.db_version:
                updated = replace(record, db_version=record.db_version + 1)
                self.rows[key] = updated
                return updated
        raise AccountCredentialConflictError("credential changed")

    async def rotate_active(
        self,
        record: AccountCredentialRecord,
        *,
        new_handle: str,
        expires_at: datetime | None,
        public_metadata: dict[str, object],
    ) -> AccountCredentialRecord | None:
        for key, current in list(self.rows.items()):
            if (
                current.id == record.id
                and current.db_version == record.db_version
                and current.status in ("ACTIVE", "ROTATING")
            ):
                del self.rows[key]
                return await self.create(
                    credential_type=record.credential_type,
                    handle=new_handle,
                    owner_account_id=record.owner_account_id,
                    subject_account_id=record.subject_account_id,
                    account_identity_id=record.account_identity_id,
                    expires_at=expires_at,
                    public_metadata=public_metadata,
                    encrypted_payload=record.encrypted_payload,
                )
        return None

    async def revoke(self, credential_type: AccountCredentialType, handle: str) -> bool:
        record = self.rows.get((credential_type, handle))
        if record is None or record.status == "REVOKED":
            return False
        self.rows[(credential_type, handle)] = replace(record, status="REVOKED")
        return True


class MemoryIdentityStore:
    async def resolve_or_materialize(self, **kwargs) -> AccountIdentityRecord:
        return AccountIdentityRecord(
            account_id="account-1",
            account_type="user",
            identity_id="identity-1",
            issuer=kwargs["issuer"],
            subject=kwargs["subject"],
        )


def test_client_secret_basic_form_encodes_then_base64() -> None:
    import base64

    header = client_secret_basic_header("client id", "secret/value")
    encoded = header.removeprefix("Basic ")
    decoded = base64.b64decode(encoded).decode()
    assert decoded == "client+id:secret%2Fvalue"


def test_pkce_s256_is_stable() -> None:
    challenge = pkce_challenge("verifier")
    assert challenge
    assert "=" not in challenge
    assert challenge == pkce_challenge("verifier")


def _confidential_auth_config(
    *,
    authorization_endpoint: str = "https://idp.example.com/authorize",
    bearer_token_source: OIDCTokenSource = "access_token",
) -> AuthConfig:
    return AuthConfig(
        enabled=True,
        oidc=OIDCConfig(
            enabled=True,
            audience="test-audience",
            issuer="https://idp.example.com",
            confidential_client=OIDCConfidentialClientConfig(
                client_id="nemo-helix-user",
                client_secret_env_var="NHX_OIDC_CLIENT_SECRET",
                login_redirect_uri="https://nemo.example.com/apis/auth/v2/login/callback",
                authorization_endpoint=authorization_endpoint,
                token_endpoint="https://idp.example.com/token",
                bearer_token_source=bearer_token_source,
            ),
            server_sessions=OIDCServerSessionsConfig(encryption_key_env_var="NHX_AUTH_SESSION_ENCRYPTION_KEY"),
        ),
    )


def _public_broker_auth_config() -> AuthConfig:
    return AuthConfig(
        enabled=True,
        oidc=OIDCConfig(
            enabled=True,
            audience="test-audience",
            issuer="https://idp.example.com",
            public_client=OIDCPublicClientConfig(
                client_id="nemo-helix-public",
                server_side_sessions=True,
                authorization_endpoint="https://idp.example.com/authorize",
                token_endpoint="https://idp.example.com/token",
            ),
            server_sessions=OIDCServerSessionsConfig(encryption_key_env_var="NHX_AUTH_SESSION_ENCRYPTION_KEY"),
        ),
    )


@pytest.mark.asyncio
async def test_login_store_pop_is_single_use_and_kind_scoped() -> None:
    engine, _session_maker, store = await _new_login_store()
    try:
        await store.put("token_authorization_txn", "state", {"verifier": "secret"}, ttl_seconds=60)

        assert await store.pop("other_txn", "state") is None
        record = await store.pop("token_authorization_txn", "state")
        assert record is not None
        assert record.payload == {"verifier": "secret"}
        assert await store.pop("token_authorization_txn", "state") is None
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_login_store_pop_rejects_expired_transaction_and_deletes_row() -> None:
    engine, session_maker, store = await _new_login_store()
    try:
        await store.put("token_authorization_txn", "state", {"verifier": "secret"}, ttl_seconds=-1)

        assert await store.pop("token_authorization_txn", "state") is None
        assert await _login_transaction_kinds(session_maker) == set()
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_login_store_get_rejects_expired_transaction() -> None:
    engine, _session_maker, store = await _new_login_store()
    try:
        await store.put("token_authorization_txn", "state", {"verifier": "secret"}, ttl_seconds=-1)

        assert await store.get("token_authorization_txn", "state") is None
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_login_store_put_purges_abandoned_expired_transactions() -> None:
    engine, session_maker, store = await _new_login_store()
    try:
        await store.put("expired_txn", "expired-state", {"verifier": "expired"}, ttl_seconds=-1)
        await store.put("valid_txn", "valid-state", {"verifier": "valid"}, ttl_seconds=60)
        await store.put("next_txn", "next-state", {"verifier": "next"}, ttl_seconds=60)

        assert await _login_transaction_kinds(session_maker) == {"valid_txn", "next_txn"}
    finally:
        await engine.dispose()


def test_login_transaction_expiry_has_index() -> None:
    assert "idx_auth_login_transactions_expires" in {index.name for index in DBAuthLoginTransaction.__table__.indexes}


async def _new_login_store() -> tuple[AsyncEngine, async_sessionmaker[AsyncSession], OidcLoginStore]:
    engine = create_async_engine("sqlite+aiosqlite://")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    session_maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    return engine, session_maker, OidcLoginStore(session_maker, "encryption-key")


async def _login_transaction_kinds(session_maker: async_sessionmaker[AsyncSession]) -> set[str]:
    async with session_maker() as session:
        result = await session.scalars(select(DBAuthLoginTransaction.kind))
        return set(result.all())


@pytest.fixture(scope="module")
def broker_signing_key_file(tmp_path_factory: pytest.TempPathFactory) -> Path:
    key_file = tmp_path_factory.mktemp("broker") / "signing-key.pem"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_file.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return key_file


@pytest.fixture
def broker_app(monkeypatch: pytest.MonkeyPatch, broker_signing_key_file: Path):
    transactions = MemoryLoginStore()
    credentials = MemoryCredentialStore()
    identities = MemoryIdentityStore()
    config = _confidential_auth_config()
    config.token_signing.private_key_file = str(broker_signing_key_file)
    Configuration.set_override(config)
    Configuration.set_override(
        HelixConfig(
            runtime=Runtime.NONE,
            base_url="http://nemo-api:8080",
            advertised_base_url="https://nemo.example.com",
        )
    )
    monkeypatch.setenv("NHX_OIDC_CLIENT_SECRET", "user-login-secret")
    monkeypatch.setenv("NHX_AUTH_SESSION_ENCRYPTION_KEY", "session-key")

    async def resolved_token(*args, **kwargs) -> TokenClaims:
        return TokenClaims(
            subject="user-1",
            email="user@example.com",
            groups=["nemo-users"],
            scopes=["openid"],
            raw_claims={
                "sub": "user-1",
                "email": "user@example.com",
                "name": "User One",
                "exp": int(time.time()) + 3600,
            },
        )

    monkeypatch.setattr(JWTValidator, "validate_token", resolved_token)
    app = FastAPI()
    from nhx.core.auth.oidc_broker.routes import router

    app.dependency_overrides[get_login_store] = lambda: transactions
    app.dependency_overrides[get_credential_store] = lambda: credentials
    app.dependency_overrides[get_identity_store] = lambda: identities
    app.include_router(router, prefix="/apis/auth")
    yield TestClient(app, base_url="https://nemo.example.com"), transactions, credentials
    Configuration.clear_overrides()


def _start_cli_authorization(client: TestClient, oidc_client: str = "confidential") -> tuple[str, Httpx2Response]:
    start = client.post(
        "/apis/auth/v2/authorize",
        params={"client": oidc_client},
        json={
            "redirect_uri": "http://127.0.0.1:54321/callback",
            "code_challenge": _CLI_CODE_CHALLENGE,
            "state": _CLI_STATE,
        },
    )
    transaction_id = start.json()["transaction_id"]
    redirect = client.get(start.json()["authorization_url"], follow_redirects=False)
    return transaction_id, redirect


def _start_web_session_login(
    client: TestClient,
    *,
    oidc_client: str = "confidential",
    return_to: str = "/studio/workspaces/example",
) -> tuple[str, Httpx2Response]:
    redirect = client.get(
        "/apis/auth/v2/login",
        params={"client": oidc_client, "return_to": return_to},
        follow_redirects=False,
    )
    state = parse_qs(urlparse(redirect.headers["location"]).query)["state"][0]
    return state, redirect


@pytest.mark.parametrize("client_name", ["public", "confidential"])
@pytest.mark.parametrize("flow", ["browser", "cli"])
@pytest.mark.parametrize("selected_token", ["valid", "missing", "invalid"])
def test_callback_validates_selected_client_bearer(
    broker_app,
    monkeypatch: pytest.MonkeyPatch,
    client_name: str,
    flow: str,
    selected_token: str,
) -> None:
    client, _transactions, credentials = broker_app
    config = _confidential_auth_config()
    public = _public_broker_auth_config().oidc.public_client
    assert public is not None
    assert config.oidc.confidential_client is not None
    config.oidc.public_client = public
    Configuration.set_override(config)
    validated = []

    async def resolve_selected(validator: JWTValidator, token: str) -> TokenClaims | None:
        validated.append(token)
        if token != "selected-signed-jwt":
            return None
        return TokenClaims(
            subject="user-1",
            email=None,
            groups=[],
            scopes=[],
            raw_claims={"sub": "user-1", "exp": int(time.time()) + 3600},
        )

    monkeypatch.setattr(JWTValidator, "validate_token", resolve_selected)
    tokens = {"access_token": "opaque-access-token", "id_token": "unselected-id-token"}
    tokens["access_token"] = "selected-signed-jwt"
    if selected_token == "missing":
        del tokens["access_token"]
    elif selected_token == "invalid":
        tokens["access_token"] = "invalid-jwt"
    with respx.mock:
        respx.post("https://idp.example.com/token").respond(200, json=tokens)
        if flow == "browser":
            state, _redirect = _start_web_session_login(client, oidc_client=client_name)
        else:
            start = client.post(
                "/apis/auth/v2/authorize",
                params={"client": client_name},
                json={
                    "redirect_uri": "http://127.0.0.1:54321/callback",
                    "code_challenge": _CLI_CODE_CHALLENGE,
                    "state": _CLI_STATE,
                },
            )
            assert start.status_code == 200
            state = start.json()["transaction_id"]
        callback = client.get(
            "/apis/auth/v2/login/callback",
            params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )

    if selected_token == "missing":
        assert callback.status_code == 502, callback.text
        assert validated == []
        assert not credentials.rows
    elif selected_token == "invalid":
        assert callback.status_code == 401, callback.text
        assert validated == ["invalid-jwt"]
        assert not credentials.rows
    else:
        assert callback.status_code == 302, callback.text
        assert validated == ["selected-signed-jwt"]
        assert len(credentials.rows) == 1


@pytest.mark.parametrize("client_name", ["public", "confidential"])
@pytest.mark.parametrize("flow", ["browser", "cli"])
@pytest.mark.parametrize("client_claims", [(), ("azp",), ("client_id",), ("azp", "client_id")])
def test_broker_id_token_sign_in(
    broker_app,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    client_name: str,
    flow: str,
    client_claims: tuple[str, ...],
) -> None:
    client, _transactions, credentials = broker_app
    config = _confidential_auth_config(bearer_token_source="id_token")
    cookie_name = "__nhx_oidc_login"
    if client_name == "confidential":
        cookie_name = "__Host-custom_oidc_login"
        config.oidc.server_sessions = OIDCServerSessionsConfig(
            encryption_key_env_var="NHX_AUTH_SESSION_ENCRYPTION_KEY", login_state_cookie_name=cookie_name
        )
    public = _public_broker_auth_config().oidc.public_client
    assert public is not None and config.oidc.confidential_client is not None
    public.bearer_token_source = "id_token"
    config.oidc.public_client = public
    config.oidc.groups_claim = "roles"
    config.oidc.jwks_uri = "https://idp.example.com/jwks"
    signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_file = tmp_path / "helix-signing.pem"
    key_file.write_bytes(
        signing_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    config.token_signing.private_key_file = str(key_file)
    Configuration.set_override(config)
    monkeypatch.setattr(JWTValidator, "validate_token", _VALIDATE_PROVIDER_TOKEN)

    idp_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    idp_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(idp_key.public_key()))
    idp_jwk["kid"] = "idp"
    start = _start_web_session_login if flow == "browser" else _start_cli_authorization

    with respx.mock:
        respx.get(config.oidc.jwks_uri).respond(200, json={"keys": [idp_jwk]})
        token_route = respx.post("https://idp.example.com/token")
        if flow == "browser":
            state, redirect = start(client, oidc_client=client_name)
            assert redirect.cookies.get(cookie_name) == state
            assert "Max-Age=600" in redirect.headers["set-cookie"]
            client.cookies.clear()
            wrong_browser = client.get(
                "/apis/auth/v2/login/callback",
                params={"code": "auth-code", "state": state},
                follow_redirects=False,
            )
            assert wrong_browser.status_code == 400
            assert not token_route.called

        for invalid_claims in (
            {"nonce": "wrong-nonce"},
            {"aud": "another-client"},
            {"iss": "https://other.example.com"},
            {"azp": "another-client"},
            {"client_id": "another-client"},
            {"azp": None},
            {"client_id": None},
            {"exp": 1},
            {"aud": ["nemo-helix-public", "nemo-helix-user", "evalhub"]},
            {},
        ):
            state, redirect = start(client, oidc_client=client_name)
            params = parse_qs(urlparse(redirect.headers["location"]).query)
            client_id = params["client_id"][0]
            now = int(time.time())
            id_token = jwt.encode(
                {
                    "iss": config.oidc.issuer,
                    "sub": "federated-user",
                    "aud": [client_id, config.oidc.audience],
                    **dict.fromkeys(client_claims, client_id),
                    "iat": now,
                    "exp": now + 300,
                    "nonce": params["nonce"][0],
                    "roles": {"nhx-admin": "Application administrator"},
                    **invalid_claims,
                },
                idp_key,
                algorithm="RS256",
                headers={"kid": "idp"},
            )
            token_route.respond(200, json={"id_token": id_token, "access_token": "provider-access"})
            callback = client.get(
                "/apis/auth/v2/login/callback",
                params={"code": "auth-code", "state": state},
                follow_redirects=False,
            )
            if invalid_claims:
                assert callback.json() == {"detail": "Identity provider returned an invalid id_token"}
                assert callback.status_code == 401
                assert not credentials.rows
            else:
                assert callback.status_code == 302, callback.text

        assert all(record.encrypted_payload is None for record in credentials.rows.values())
        assert asyncio.run(resolve_bearer_token(config, id_token)) is None
        api_claims = {
            "iss": config.oidc.issuer,
            "sub": "api-user",
            "aud": config.oidc.audience,
            "iat": now,
            "exp": now + 300,
        }
        direct_public = public.model_copy(update={"server_side_sessions": False, "bearer_token_source": "access_token"})
        direct_config = config.model_copy(
            update={"oidc": config.oidc.model_copy(update={"public_client": direct_public})}
        )
        for api_client_id, accepted in ((None, False), (public.client_id, True), ("nemo-helix-user", False)):
            client_claim = {"client_id": api_client_id} if api_client_id is not None else {}
            api_token = jwt.encode({**api_claims, **client_claim}, idp_key, algorithm="RS256", headers={"kid": "idp"})
            assert asyncio.run(resolve_bearer_token(config, api_token)) is None
            assert (asyncio.run(resolve_bearer_token(direct_config, api_token)) is not None) is accepted
        direct_public.bearer_token_source = "id_token"
        direct_id_claims = {**api_claims, "aud": public.client_id, "nonce": "browser-nonce", "azp": public.client_id}
        direct_id_token = jwt.encode(direct_id_claims, idp_key, algorithm="RS256", headers={"kid": "idp"})
        assert asyncio.run(resolve_bearer_token(direct_config, direct_id_token)) is not None
        assert asyncio.run(resolve_bearer_token(config, direct_id_token)) is None
        assert asyncio.run(resolve_bearer_token(direct_config, api_token)) is None
        confidential_only = config.model_copy(update={"oidc": config.oidc.model_copy(update={"public_client": None})})
        assert asyncio.run(resolve_bearer_token(confidential_only, api_token)) is None
        if flow == "browser":
            cleared_cookie = next(
                header for header in callback.headers.get_list("set-cookie") if header.startswith(f"{cookie_name}=")
            )
            assert "Max-Age=0" in cleared_cookie
            assert client.get("/apis/auth/v2/session").json()["groups"] == ["nhx-admin"]
            return

        code = parse_qs(urlparse(callback.headers["location"]).query)["code"][0]
        response = client.post(
            "/apis/auth/v2/token",
            json={"grant_type": "authorization_code", "code": code, "code_verifier": _CLI_CODE_VERIFIER},
        )
        assert response.status_code == 200, response.text
        issued = response.json()
        assert set(issued) == {"access_token", "token_type", "expires_in", "refresh_token"}
        access_token = issued["access_token"]
        assert access_token not in (id_token, "provider-access")
        resolved = asyncio.run(resolve_bearer_token(config, access_token))
        assert resolved is not None
        assert resolved.token_kind == "helix_user_access_token"
        assert resolved.principal.groups == ["nhx-admin"]
        assert resolved.principal.account_id == "account-1"
        refresh = issued["refresh_token"]
        initial_expiry = credentials.rows[("broker_refresh", refresh)].expires_at
        requests_at_login = token_route.call_count
        refreshed = client.post("/apis/auth/v2/token", json={"grant_type": "refresh_token", "refresh_token": refresh})
        assert refreshed.status_code == 200, refreshed.text
        assert token_route.call_count == requests_at_login
        assert ("broker_refresh", refresh) not in credentials.rows
        assert credentials.rows[("broker_refresh", refreshed.json()["refresh_token"])].expires_at == initial_expiry


def test_web_session_login_sets_account_bound_cookie_and_supports_logout(broker_app) -> None:
    client, _transactions, credentials = broker_app
    with respx.mock:
        token_route = respx.post("https://idp.example.com/token").mock(
            return_value=httpx.Response(
                200,
                json={"access_token": "provider-access", "refresh_token": "provider-refresh"},
            )
        )
        state, redirect = _start_web_session_login(client)
        provider_query = parse_qs(urlparse(redirect.headers["location"]).query)
        assert provider_query["client_id"] == ["nemo-helix-user"]
        assert provider_query["redirect_uri"] == ["https://nemo.example.com/apis/auth/v2/login/callback"]

        callback = client.get(
            "/apis/auth/v2/login/callback",
            params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )

    assert callback.status_code == 302
    assert callback.headers["location"] == "/studio/workspaces/example"
    assert token_route.calls[0].request.headers["authorization"] == client_secret_basic_header(
        "nemo-helix-user", "user-login-secret"
    )
    session_handle = callback.cookies["nhx_session"]
    session_record = credentials.rows[("web_session", session_handle)]
    assert session_record.owner_account_id == "account-1"
    assert session_record.account_identity_id == "identity-1"
    assert session_record.public_metadata["oidc_client"] == "confidential"
    assert session_record.encrypted_payload is not None
    assert "provider-access" not in session_record.encrypted_payload
    assert "provider-refresh" not in session_record.encrypted_payload

    session = client.get("/apis/auth/v2/session")
    assert session.status_code == 200
    assert session.json() == {
        "id": "user-1",
        "email": "user@example.com",
        "groups": ["nemo-users"],
        "account_id": "account-1",
        "authz_aliases": ["user-1", "user@example.com"],
    }
    assert "provider-access" not in session.text

    missing_csrf = client.post("/apis/auth/v2/logout")
    assert missing_csrf.status_code == 403
    assert client.get("/apis/auth/v2/session").status_code == 200

    logout = client.post("/apis/auth/v2/logout", headers={"X-Source": "NeMo Studio"})
    assert logout.status_code == 204
    assert credentials.rows[("web_session", session_handle)].status == "REVOKED"
    assert client.get("/apis/auth/v2/session").status_code == 401


def test_public_web_session_login_exchanges_without_client_secret(broker_app) -> None:
    client, _transactions, credentials = broker_app
    Configuration.set_override(_public_broker_auth_config())
    with respx.mock:
        token_route = respx.post("https://idp.example.com/token").mock(
            return_value=httpx.Response(200, json={"access_token": "provider-access"})
        )
        state, redirect = _start_web_session_login(client, oidc_client="public")
        provider_query = parse_qs(urlparse(redirect.headers["location"]).query)
        assert provider_query["client_id"] == ["nemo-helix-public"]

        callback = client.get(
            "/apis/auth/v2/login/callback",
            params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )

    assert callback.status_code == 302
    provider_request = token_route.calls[0].request
    assert "authorization" not in provider_request.headers
    assert parse_qs(provider_request.content.decode())["client_id"] == ["nemo-helix-public"]
    session_handle = callback.cookies["nhx_session"]
    assert credentials.rows[("web_session", session_handle)].public_metadata["oidc_client"] == "public"


@pytest.mark.parametrize(
    "return_to",
    ["https://attacker.example.com", "//attacker.example.com", r"/\\attacker.example.com"],
)
def test_web_session_login_rejects_non_relative_return_target(broker_app, return_to: str) -> None:
    client, _transactions, _credentials = broker_app

    response = client.get("/apis/auth/v2/login", params={"return_to": return_to}, follow_redirects=False)

    assert response.status_code == 400
    assert response.json() == {"detail": "return_to must be a relative path"}


def test_cli_authorization_url_preserves_provider_query_params(broker_app) -> None:
    client, _transactions, _credentials = broker_app
    Configuration.set_override(
        _confidential_auth_config(authorization_endpoint="https://idp.example.com/authorize?audience=nemo")
    )

    _transaction_id, response = _start_cli_authorization(client)

    assert response.status_code == 302
    parsed = urlparse(response.headers["location"])
    query = parse_qs(parsed.query)
    assert parsed.scheme == "https"
    assert parsed.netloc == "idp.example.com"
    assert parsed.path == "/authorize"
    assert query["audience"] == ["nemo"]
    assert query["client_id"] == ["nemo-helix-user"]
    assert query["redirect_uri"] == ["https://nemo.example.com/apis/auth/v2/login/callback"]


def test_invalid_provider_token_response_is_sanitized(broker_app) -> None:
    client, _transactions, _credentials = broker_app
    with respx.mock:
        respx.post("https://idp.example.com/token").mock(return_value=httpx.Response(200, content=b"not-json"))
        state, _redirect = _start_cli_authorization(client)

        callback = client.get(
            "/apis/auth/v2/login/callback",
            params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )

    assert callback.status_code == 502
    assert callback.json() == {"detail": "Identity provider token response was invalid"}


def test_provider_token_transport_failure_is_sanitized(broker_app) -> None:
    client, _transactions, _credentials = broker_app
    with respx.mock:
        respx.post("https://idp.example.com/token").mock(
            side_effect=httpx.ConnectError("provider details must not reach the client")
        )
        state, _redirect = _start_cli_authorization(client)

        callback = client.get(
            "/apis/auth/v2/login/callback",
            params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )

    assert callback.status_code == 502
    assert callback.json() == {"detail": "Identity provider token request failed"}
    assert "provider details" not in callback.text


def test_provider_token_error_response_is_sanitized(broker_app) -> None:
    client, _transactions, _credentials = broker_app
    with respx.mock:
        respx.post("https://idp.example.com/token").mock(
            return_value=httpx.Response(400, json={"error": "invalid_grant", "error_description": "provider details"})
        )
        state, _redirect = _start_cli_authorization(client)

        callback = client.get(
            "/apis/auth/v2/login/callback",
            params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )

    assert callback.status_code == 502
    assert callback.json() == {"detail": "Identity provider token request failed"}
    assert "provider details" not in callback.text


def test_provider_callback_error_redirects_to_cli_loopback(broker_app) -> None:
    client, _transactions, _credentials = broker_app
    state, _redirect = _start_cli_authorization(client)

    callback = client.get(
        "/apis/auth/v2/login/callback",
        params={"error": "access_denied", "error_description": "User cancelled", "state": state},
        follow_redirects=False,
    )

    assert callback.status_code == 302
    parsed = urlparse(callback.headers["location"])
    assert parsed.scheme == "http"
    assert parsed.netloc == "127.0.0.1:54321"
    assert parsed.path == "/callback"
    query = parse_qs(parsed.query)
    assert query["error"] == ["access_denied"]
    assert query["error_description"] == ["User cancelled"]
    assert query["state"] == [_CLI_STATE]


def test_provider_callback_without_code_or_error_is_rejected(broker_app) -> None:
    client, _transactions, _credentials = broker_app
    state, _redirect = _start_cli_authorization(client)

    callback = client.get(
        "/apis/auth/v2/login/callback",
        params={"state": state},
        follow_redirects=False,
    )

    assert callback.status_code == 400
    assert callback.json() == {"detail": "Login callback did not include an authorization code"}


@pytest.mark.parametrize(
    "redirect_uri",
    [
        "https://127.0.0.1:54321/callback",
        "http://example.com:54321/callback",
        "http://127.0.0.1/callback",
        "http://user@127.0.0.1:54321/callback",
        "http://127.0.0.1:54321/callback#fragment",
    ],
)
def test_token_authorization_rejects_invalid_loopback_redirect(broker_app, redirect_uri: str) -> None:
    client, _transactions, _credentials = broker_app

    response = client.post(
        "/apis/auth/v2/authorize",
        json={
            "redirect_uri": redirect_uri,
            "code_challenge": _CLI_CODE_CHALLENGE,
            "state": _CLI_STATE,
        },
    )

    assert response.status_code == 400


def test_token_endpoint_returns_opaque_refresh_handle_and_refresh_uses_provider_token(
    broker_app, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, transactions, credentials = broker_app
    with respx.mock:
        token_route = respx.post("https://idp.example.com/token").mock(
            side_effect=[
                httpx.Response(
                    200,
                    json={
                        "access_token": "provider-access-1",
                        "refresh_token": "provider-refresh-1",
                        "expires_in": 900,
                    },
                ),
                httpx.Response(
                    200,
                    json={
                        "access_token": "provider-access-2",
                        "refresh_token": "provider-refresh-2",
                        "expires_in": 30,
                    },
                ),
            ]
        )
        start = client.post(
            "/apis/auth/v2/authorize",
            json={
                "redirect_uri": "http://127.0.0.1:54321/callback",
                "code_challenge": _CLI_CODE_CHALLENGE,
                "state": _CLI_STATE,
            },
        )
        transaction_id = start.json()["transaction_id"]
        assert transaction_id in transactions.rows
        assert start.json()["authorization_url"] == f"https://nemo.example.com/apis/auth/v2/authorize/{transaction_id}"
        callback = client.get(
            "/apis/auth/v2/login/callback",
            params={"code": "auth-code", "state": transaction_id},
            follow_redirects=False,
        )
        assert token_route.calls[0].request.headers["authorization"].startswith("Basic ")
        assert b"client_secret" not in token_route.calls[0].request.content
        one_time_code = parse_qs(urlparse(callback.headers["location"]).query)["code"][0]
        pending = credentials.rows[("token_authorization_code", one_time_code)]
        assert pending.encrypted_payload is not None
        assert "provider-refresh-1" not in pending.encrypted_payload
        assert parse_qs(urlparse(callback.headers["location"]).query)["state"] == [_CLI_STATE]
        exchanged = client.post(
            "/apis/auth/v2/token",
            json={
                "grant_type": "authorization_code",
                "code": one_time_code,
                "code_verifier": _CLI_CODE_VERIFIER,
            },
        )
        assert exchanged.status_code == 200
        issued = exchanged.json()
        config = get_auth_config()
        assert issued["access_token"] != "provider-access-1"
        resolved = asyncio.run(resolve_bearer_token(config, issued["access_token"]))
        assert resolved is not None and resolved.token_kind == "helix_user_access_token"
        assert resolved.scopes == ["openid"]
        refresh_handle = issued["refresh_token"]
        assert refresh_handle != "provider-refresh-1"
        assert ("token_authorization_code", one_time_code) not in credentials.rows
        assert ("broker_refresh", refresh_handle) in credentials.rows

        from nhx.core.auth.oidc_broker import routes

        sign = routes.mint_broker_access_token
        validate_provider = JWTValidator.validate_token

        async def provider_without_verified_email(validator: JWTValidator, token: str) -> TokenClaims | None:
            claims = await validate_provider(validator, token)
            return replace(claims, email=None) if claims is not None else None

        monkeypatch.setattr(JWTValidator, "validate_token", provider_without_verified_email)

        async def unavailable(*args, **kwargs):
            raise RuntimeError("signing key temporarily unavailable")

        monkeypatch.setattr(routes, "mint_broker_access_token", unavailable)
        refresh_request = {"grant_type": "refresh_token", "refresh_token": refresh_handle}
        failed = client.post("/apis/auth/v2/token", json=refresh_request)
        assert failed.status_code == 503
        assert token_route.call_count == 2
        monkeypatch.setattr(routes, "mint_broker_access_token", sign)
        refreshed = client.post("/apis/auth/v2/token", json=refresh_request)
        assert refreshed.status_code == 200, refreshed.text
        assert token_route.call_count == 2
        assert refreshed.json()["access_token"] != "provider-access-2"
        renewed = asyncio.run(resolve_bearer_token(config, refreshed.json()["access_token"]))
        assert renewed is not None and renewed.token_kind == "helix_user_access_token"
        assert renewed.scopes == ["openid"]
        assert renewed.principal.email is None
        assert renewed.principal.authz_aliases == ["user-1"]
        assert 0 < refreshed.json()["expires_in"] <= 30
        rotated_refresh_handle = refreshed.json()["refresh_token"]
        assert rotated_refresh_handle != refresh_handle
        assert ("broker_refresh", refresh_handle) not in credentials.rows
        assert ("broker_refresh", rotated_refresh_handle) in credentials.rows
        assert token_route.calls[-1].request.content == b"grant_type=refresh_token&refresh_token=provider-refresh-1"

        reused = client.post(
            "/apis/auth/v2/token",
            json={"grant_type": "refresh_token", "refresh_token": refresh_handle},
        )
        assert reused.status_code == 400
        assert reused.json() == {"detail": "Refresh token was not found"}


@pytest.mark.parametrize(
    "refresh_payload",
    [{"id_token": "provider-id"}, {"access_token": "", "id_token": "provider-id"}],
)
def test_refresh_rejects_missing_access_token_without_rotating_handle(
    broker_app, refresh_payload: dict[str, str]
) -> None:
    client, _transactions, credentials = broker_app
    with respx.mock:
        token_route = respx.post("https://idp.example.com/token").mock(
            side_effect=[
                httpx.Response(
                    200,
                    json={"access_token": "provider-access", "refresh_token": "provider-refresh"},
                ),
                httpx.Response(200, json=refresh_payload),
                httpx.Response(200, json={"access_token": "renewed-access"}),
            ]
        )
        state, _redirect = _start_cli_authorization(client)
        callback = client.get(
            "/apis/auth/v2/login/callback",
            params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )
        one_time_code = parse_qs(urlparse(callback.headers["location"]).query)["code"][0]
        exchanged = client.post(
            "/apis/auth/v2/token",
            json={
                "grant_type": "authorization_code",
                "code": one_time_code,
                "code_verifier": _CLI_CODE_VERIFIER,
            },
        )
        assert exchanged.status_code == 200
        refresh_handle = exchanged.json()["refresh_token"]
        original_record = credentials.rows[("broker_refresh", refresh_handle)]

        rejected = client.post(
            "/apis/auth/v2/token",
            json={"grant_type": "refresh_token", "refresh_token": refresh_handle},
        )
        assert rejected.status_code == 502
        assert rejected.json() == {"detail": "Identity provider token response was incomplete"}
        retained = credentials.rows[("broker_refresh", refresh_handle)]
        assert retained == replace(original_record, db_version=retained.db_version)

        retried = client.post(
            "/apis/auth/v2/token",
            json={"grant_type": "refresh_token", "refresh_token": refresh_handle},
        )
        assert retried.status_code == 200
        assert retried.json()["access_token"] != "renewed-access"
        resolved = asyncio.run(resolve_bearer_token(get_auth_config(), retried.json()["access_token"]))
        assert resolved is not None and resolved.token_kind == "helix_user_access_token"
        assert retried.json()["refresh_token"] != refresh_handle
        assert ("broker_refresh", refresh_handle) not in credentials.rows
        assert token_route.calls[-1].request.content == b"grant_type=refresh_token&refresh_token=provider-refresh"


def test_concurrent_refresh_only_calls_provider_once(broker_app) -> None:
    client, _transactions, _credentials = broker_app
    entered = Event()
    release = Event()

    async def refresh_provider(_request: httpx.Request) -> httpx.Response:
        entered.set()
        if not await asyncio.to_thread(release.wait, 10):
            raise AssertionError("provider refresh was not released")
        return httpx.Response(200, json={"access_token": "provider-renewed"})

    with respx.mock:
        provider = respx.post("https://idp.example.com/token").respond(
            200, json={"access_token": "provider-access", "refresh_token": "provider-refresh"}
        )
        state, _redirect = _start_cli_authorization(client)
        callback = client.get(
            "/apis/auth/v2/login/callback",
            params={"code": "provider-code", "state": state},
            follow_redirects=False,
        )
        code = parse_qs(urlparse(callback.headers["location"]).query)["code"][0]
        exchanged = client.post(
            "/apis/auth/v2/token",
            json={"grant_type": "authorization_code", "code": code, "code_verifier": _CLI_CODE_VERIFIER},
        )
        assert exchanged.status_code == 200, exchanged.text
        payload = {"grant_type": "refresh_token", "refresh_token": exchanged.json()["refresh_token"]}
        provider.mock(side_effect=refresh_provider)
        with ThreadPoolExecutor(max_workers=1) as executor:
            first = executor.submit(client.post, "/apis/auth/v2/token", json=payload)
            try:
                assert entered.wait(10)
                second = client.post("/apis/auth/v2/token", json=payload)
                assert second.status_code == 409
            finally:
                release.set()
            assert first.result(timeout=10).status_code == 200
        assert provider.call_count == 2


def test_access_grant_without_provider_refresh_expires_at_provider_deadline(broker_app) -> None:
    client, _transactions, credentials = broker_app
    with respx.mock:
        provider = respx.post("https://idp.example.com/token").respond(
            200, json={"access_token": "provider-access", "expires_in": 30}
        )
        state, _redirect = _start_cli_authorization(client)
        callback = client.get(
            "/apis/auth/v2/login/callback",
            params={"code": "provider-code", "state": state},
            follow_redirects=False,
        )
        assert callback.status_code == 302, callback.text
        code = parse_qs(urlparse(callback.headers["location"]).query)["code"][0]
        exchanged = client.post(
            "/apis/auth/v2/token",
            json={"grant_type": "authorization_code", "code": code, "code_verifier": _CLI_CODE_VERIFIER},
        )
        assert exchanged.status_code == 200, exchanged.text
        assert 0 < exchanged.json()["expires_in"] <= 30
        handle = exchanged.json()["refresh_token"]
        record = credentials.rows[("broker_refresh", handle)]
        assert record.encrypted_payload is None
        record.public_metadata["provider_grant_expires_at"] = int(time.time()) - 1

        refreshed = client.post("/apis/auth/v2/token", json={"grant_type": "refresh_token", "refresh_token": handle})
        assert refreshed.status_code == 401
        assert provider.call_count == 1


def test_token_endpoint_rejects_wrong_cli_code_verifier(broker_app) -> None:
    client, _transactions, credentials = broker_app
    with respx.mock:
        respx.post("https://idp.example.com/token").mock(
            return_value=httpx.Response(
                200,
                json={"access_token": "provider-access", "refresh_token": "provider-refresh"},
            )
        )
        state, _redirect = _start_cli_authorization(client)
        callback = client.get(
            "/apis/auth/v2/login/callback",
            params={"code": "auth-code", "state": state},
            follow_redirects=False,
        )
        one_time_code = parse_qs(urlparse(callback.headers["location"]).query)["code"][0]

    response = client.post(
        "/apis/auth/v2/token",
        json={
            "grant_type": "authorization_code",
            "code": one_time_code,
            "code_verifier": "wrong-verifier" * 4,
        },
    )

    assert response.status_code == 400
    assert response.json() == {"detail": "Code verifier did not match"}
    assert ("token_authorization_code", one_time_code) in credentials.rows

    accepted = client.post(
        "/apis/auth/v2/token",
        json={
            "grant_type": "authorization_code",
            "code": one_time_code,
            "code_verifier": _CLI_CODE_VERIFIER,
        },
    )
    assert accepted.status_code == 200


def test_public_broker_exchanges_without_client_secret_basic(broker_app) -> None:
    client, _transactions, credentials = broker_app
    config = _public_broker_auth_config()
    config.token_signing = get_auth_config().token_signing
    Configuration.set_override(config)
    with respx.mock:
        token_route = respx.post("https://idp.example.com/token").mock(
            return_value=httpx.Response(
                200,
                json={"access_token": "provider-access", "refresh_token": "provider-refresh"},
            )
        )
        start = client.post(
            "/apis/auth/v2/authorize?client=public",
            json={
                "redirect_uri": "http://127.0.0.1:54321/callback",
                "code_challenge": _CLI_CODE_CHALLENGE,
                "state": _CLI_STATE,
            },
        )
        transaction_id = start.json()["transaction_id"]
        redirect = client.get(start.json()["authorization_url"], follow_redirects=False)
        provider_query = parse_qs(urlparse(redirect.headers["location"]).query)
        assert provider_query["client_id"] == ["nemo-helix-public"]
        assert provider_query["redirect_uri"] == ["https://nemo.example.com/apis/auth/v2/login/callback"]

        callback = client.get(
            "/apis/auth/v2/login/callback",
            params={"code": "auth-code", "state": transaction_id},
            follow_redirects=False,
        )

    provider_request = token_route.calls[0].request
    assert "authorization" not in provider_request.headers
    provider_form = parse_qs(provider_request.content.decode())
    assert provider_form["client_id"] == ["nemo-helix-public"]
    assert provider_form["code_verifier"]
    one_time_code = parse_qs(urlparse(callback.headers["location"]).query)["code"][0]
    pending = credentials.rows[("token_authorization_code", one_time_code)]
    assert pending.encrypted_payload is not None
    assert "provider-refresh" not in pending.encrypted_payload
    exchanged = client.post(
        "/apis/auth/v2/token?client=public",
        json={
            "grant_type": "authorization_code",
            "code": one_time_code,
            "code_verifier": _CLI_CODE_VERIFIER,
        },
    )
    assert exchanged.status_code == 200
    assert exchanged.json()["access_token"] != "provider-access"
    resolved = asyncio.run(resolve_bearer_token(config, exchanged.json()["access_token"]))
    assert resolved is not None and resolved.token_kind == "helix_user_access_token"
    refresh_handle = exchanged.json()["refresh_token"]

    with respx.mock:
        refresh_route = respx.post("https://idp.example.com/token").mock(
            return_value=httpx.Response(200, json={"access_token": "provider-access-2"})
        )
        refreshed = client.post(
            "/apis/auth/v2/token?client=public",
            json={"grant_type": "refresh_token", "refresh_token": refresh_handle},
        )

    assert refreshed.status_code == 200
    assert refreshed.json()["access_token"] != "provider-access-2"
    renewed = asyncio.run(resolve_bearer_token(config, refreshed.json()["access_token"]))
    assert renewed is not None and renewed.token_kind == "helix_user_access_token"
    assert "authorization" not in refresh_route.calls[0].request.headers
    assert parse_qs(refresh_route.calls[0].request.content.decode()) == {
        "grant_type": ["refresh_token"],
        "refresh_token": ["provider-refresh"],
        "client_id": ["nemo-helix-public"],
    }


@pytest.mark.parametrize(
    "payload",
    [
        {"grant_type": "authorization_code"},
        {
            "grant_type": "authorization_code",
            "code": "code",
            "code_verifier": "not-ascii-\N{LATIN SMALL LETTER E WITH ACUTE}" * 5,
        },
        {"grant_type": "refresh_token"},
        {"grant_type": "unsupported", "code": "code", "code_verifier": _CLI_CODE_VERIFIER},
        {
            "grant_type": "authorization_code",
            "code": "code",
            "code_verifier": _CLI_CODE_VERIFIER,
            "refresh_token": "refresh",
        },
    ],
)
def test_token_endpoint_rejects_invalid_grant_shapes(broker_app, payload: dict[str, str]) -> None:
    client, _transactions, _credentials = broker_app

    response = client.post("/apis/auth/v2/token", json=payload)

    assert response.status_code == 422


def test_discovery_advertises_only_configured_clients() -> None:
    from nhx.core.auth.api.v2.discovery.endpoints import get_auth_discovery

    Configuration.set_override(_confidential_auth_config())
    Configuration.set_override(
        HelixConfig(
            runtime=Runtime.NONE,
            base_url="http://nemo-api:8080",
            advertised_base_url="https://nemo.example.com",
        )
    )
    try:
        import asyncio

        result = asyncio.run(get_auth_discovery())
    finally:
        Configuration.clear_overrides()
    assert result.oidc is not None
    dumped = result.oidc.model_dump()
    assert [client["name"] for client in dumped["clients"]] == ["confidential"]
    assert [client["client_authentication"] for client in dumped["clients"]] == ["client_secret_basic"]
    assert dumped["clients"][0]["default"] is True
    assert dumped["clients"][0]["authorization_start_endpoint"] == "https://nemo.example.com/apis/auth/v2/authorize"
    assert dumped["clients"][0]["broker_token_endpoint"] == "https://nemo.example.com/apis/auth/v2/token"
    assert "client_id" not in dumped
    assert "client_secret" not in dumped
    assert "NHX_OIDC_CLIENT_SECRET" not in str(dumped)


def test_broker_redirects_advertise_302_location_responses(broker_app) -> None:
    client, _transactions, _credentials = broker_app

    paths = client.app.openapi()["paths"]

    for path in ("/apis/auth/v2/authorize/{transaction_id}", "/apis/auth/v2/login/callback"):
        responses = paths[path]["get"]["responses"]
        assert "200" not in responses
        response = responses["302"]
        assert response["headers"]["Location"]["schema"] == {"type": "string"}
