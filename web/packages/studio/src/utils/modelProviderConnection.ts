// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

import type { ModelProvider } from '@nemo/sdk/generated/platform/schema';

export function modelProviderConnection(provider: ModelProvider) {
  return provider.backend_config ?? provider;
}
