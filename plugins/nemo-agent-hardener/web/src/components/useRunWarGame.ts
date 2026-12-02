// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

import { pollRunForJob } from '@agent-hardener/components/pollRunForJob';
import { useAgentHardenerCreateJob } from '@agent-hardener/generated/api';
import { useToast } from '@agent-hardener/host';
import { getAgentHardenerRunDetailsRoute, getAgentHardenerRunListRoute } from '@agent-hardener/paths';
import { useLatestAbortController } from '@nemo/common';
import { useNavigate } from 'react-router';

// Submit the war-game job for a manifest and open the run it creates. The service-driven job creates its
// run record shortly after it starts (linked by job_id), so we poll the newest runs for that link and
// navigate to the run detail; fall back to the runs list if it doesn't appear.
export const useRunWarGame = (workspace: string) => {
  const navigate = useNavigate();
  const toast = useToast();
  const latestPoll = useLatestAbortController();

  // The worker creates the run record right as the job starts, so we poll the newest runs for the one
  // linked to this job and jump to its Swarm tab the instant it appears. Poll snappily (0.5s) over a wide
  // window (~30s) so slow job starts still land on the run — only fall back to the list if it never shows.
  const openRunForJob = async (jobName: string): Promise<void> => {
    const { signal } = latestPoll.renew();
    try {
      const runName = await pollRunForJob(workspace, jobName, {
        attempts: 60,
        intervalMs: 500,
        signal,
      });
      if (runName) {
        navigate(getAgentHardenerRunDetailsRoute(workspace, runName));
      } else {
        navigate(getAgentHardenerRunListRoute(workspace));
      }
    } catch (error) {
      if (!signal.aborted) {
        throw error;
      }
    }
  };

  return useAgentHardenerCreateJob({
    mutation: {
      onSuccess: (job) => {
        toast.success('War-game started — opening the run…');
        void openRunForJob(job.name);
      },
      onError: () => toast.error('Failed to start the war-game.'),
    },
  });
};
