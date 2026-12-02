// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

import type { ModelProvider } from '@nemo/sdk/generated/platform/schema';
import { PLATFORM_BASE_URL } from '@studio/constants/environment';
import { server } from '@studio/mocks/node';
import { EditInferenceProviderModal } from '@studio/routes/InferenceProvidersListRoute/EditInferenceProviderModal';
import { render, screen } from '@studio/tests/util/render';
import { waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';

it('edits nested settings without repopulating legacy fields or losing the auth format', async () => {
  const provider: ModelProvider = {
    name: 'nested-provider',
    workspace: 'test-workspace',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    backend_type: 'generic_http',
    backend_config: {
      host_url: 'https://old.example/v1',
      auth_header_format: 'X-Key: <auth_secret>',
    },
  };
  let submitted: unknown;
  server.use(
    http.put(
      `${PLATFORM_BASE_URL}/apis/models/v2/workspaces/test-workspace/providers/nested-provider`,
      async ({ request }) => {
        submitted = await request.json();
        return HttpResponse.json(provider);
      }
    )
  );
  const user = userEvent.setup();
  render(
    <EditInferenceProviderModal
      workspace="test-workspace"
      provider={provider}
      open
      onClose={vi.fn()}
    />
  );
  const host = await screen.findByRole('textbox', { name: 'Host URL' });
  expect(host).toHaveValue('https://old.example/v1');
  await user.clear(host);
  await user.type(host, 'https://new.example/v1');
  await user.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => {
    expect(submitted).toMatchObject({
      backend_type: 'generic_http',
      backend_config: {
        host_url: 'https://new.example/v1',
        auth_header_format: 'X-Key: <auth_secret>',
      },
    });
  });
  expect(submitted).not.toHaveProperty('host_url');
  expect(submitted).not.toHaveProperty('api_key_secret_name');
  expect(submitted).not.toHaveProperty('auth_header_format');
});
