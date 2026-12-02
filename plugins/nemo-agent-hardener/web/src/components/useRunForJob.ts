// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

import {
  getAgentHardenerListRunsQueryKey,
  useAgentHardenerListRuns,
} from '@agent-hardener/generated/api';
import type { AgentHardenerRun } from '@agent-hardener/generated/schema';
import { useQueryClient } from '@tanstack/react-query';

interface UseRunForJobOptions {
  attempts: number;
  intervalMs: number;
}

export interface RunForJob {
  runName: string | undefined;
  gaveUp: boolean;
}

const LIST_PARAMS = { sort: '-created_at', page_size: 20 };

const findRunName = (runs: unknown, jobName: string): string | undefined =>
  (runs as AgentHardenerRun[] | undefined)?.find((run) => run.job_id === jobName)?.name ?? undefined;

// A service-driven job creates its run record shortly after it starts, linked by job_id.
export const useRunForJob = (
  workspace: string,
  jobName: string,
  { attempts, intervalMs }: UseRunForJobOptions
): RunForJob => {
  const queryClient = useQueryClient();
  const queryKey = [...getAgentHardenerListRunsQueryKey(workspace, LIST_PARAMS), jobName];
  const { data: runName, dataUpdatedAt } = useAgentHardenerListRuns(workspace, LIST_PARAMS, {
    query: {
      queryKey,
      enabled: Boolean(jobName),
      select: (response) => findRunName(response.data, jobName),
      refetchInterval: (listQuery) => {
        const found = findRunName(listQuery.state.data?.data, jobName);
        if (found || listQuery.state.dataUpdateCount >= attempts) {
          return false;
        }
        return intervalMs;
      },
    },
  });

  // Reading dataUpdatedAt re-renders on every poll; the result itself has no update count.
  const polls = dataUpdatedAt ? (queryClient.getQueryState(queryKey)?.dataUpdateCount ?? 0) : 0;

  return {
    runName,
    gaveUp: Boolean(jobName) && !runName && polls >= attempts,
  };
};
