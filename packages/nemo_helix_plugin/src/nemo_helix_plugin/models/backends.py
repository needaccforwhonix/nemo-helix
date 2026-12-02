# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Wire configuration and legacy resolution for model provider backends."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class ModelProviderBackendType(StrEnum):
    GENERIC_HTTP = "generic_http"


class GenericHTTPBackendConfig(BaseModel):
    """Connection settings for a generic HTTP inference endpoint."""

    model_config = ConfigDict(extra="forbid")

    host_url: str = Field(description="Upstream HTTP endpoint URL.", max_length=2048)
    api_key_secret_name: str | None = Field(
        default=None, description="Name of a Secrets service secret containing the upstream API key.", max_length=255
    )
    auth_header_format: str | None = Field(
        default=None,
        description="Literal header format containing <auth_secret>. Defaults to 'Authorization: Bearer <auth_secret>'.",
        max_length=1024,
    )


class ModelProviderConnection(BaseModel):
    """Preserve the wire representation while resolving legacy HTTP settings internally."""

    backend_type: ModelProviderBackendType = Field(
        default=ModelProviderBackendType.GENERIC_HTTP, description="Upstream backend integration."
    )
    backend_config: GenericHTTPBackendConfig | None = Field(
        default=None,
        description="Backend connection settings. Cannot be combined with populated legacy HTTP fields.",
    )
    host_url: str | None = Field(default=None, description="Legacy upstream endpoint URL.", max_length=2048)
    api_key_secret_name: str | None = Field(default=None, max_length=255)
    auth_header_format: str | None = Field(default=None, max_length=1024)

    @property
    def http_config(self) -> GenericHTTPBackendConfig:
        """Effective HTTP settings; does not migrate or revalidate persisted legacy values."""
        if self.backend_config is not None:
            return self.backend_config
        return GenericHTTPBackendConfig.model_construct(
            host_url=self.host_url or "",
            api_key_secret_name=self.api_key_secret_name,
            auth_header_format=self.auth_header_format,
        )

    def validate_connection(self) -> None:
        """Validate representation on writes, leaving historical reads permissive."""
        if self.backend_config is not None:
            if any(value is not None for value in (self.host_url, self.api_key_secret_name, self.auth_header_format)):
                raise ValueError(
                    "backend_config cannot be combined with host_url, api_key_secret_name, or auth_header_format; "
                    "use either nested configuration or legacy fields"
                )
        elif self.host_url is None:
            raise ValueError("Provide backend_config or the legacy host_url")
