// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

import { agentHardenerListRuns } from '@agent-hardener/generated/api';
import type { AgentHardenerRun } from '@agent-hardener/generated/schema';

interface PollRunForJobOptions {
  attempts: number;
  intervalMs: number;
  signal: AbortSignal;
}

export const pollRunForJob = async (
  workspace: string,
  jobName: string,
  { attempts, intervalMs, signal }: PollRunForJobOptions
): Promise<string | undefined> => {
  for (let attempt = 0; attempt < attempts; attempt++) {
    const { data } = await agentHardenerListRuns(
      workspace,
      { sort: '-created_at', page_size: 20 },
      signal
    );
    const run = (data as AgentHardenerRun[] | undefined)?.find((r) => r.job_id === jobName);
    if (run?.name) {
      return run.name;
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
    signal.throwIfAborted();
  }
  return undefined;
};
