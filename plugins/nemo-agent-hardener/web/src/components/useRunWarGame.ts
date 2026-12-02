// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

import { useRunForJob } from '@agent-hardener/components/useRunForJob';
import { useAgentHardenerCreateJob } from '@agent-hardener/generated/api';
import { useToast } from '@agent-hardener/host';
import { getAgentHardenerRunDetailsRoute, getAgentHardenerRunListRoute } from '@agent-hardener/paths';
import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router';

// Submit the war-game job for a manifest and open the run it creates. The service-driven job creates its
// run record shortly after it starts (linked by job_id), so we poll the newest runs for that link and
// navigate to the run detail; fall back to the runs list if it doesn't appear.
export const useRunWarGame = (workspace: string) => {
  const navigate = useNavigate();
  const toast = useToast();
  const [jobName, setJobName] = useState('');

  // The worker creates the run record right as the job starts, so we poll the newest runs for the one
  // linked to this job and jump to its Swarm tab the instant it appears. Poll snappily (0.5s) over a wide
  // window (~30s) so slow job starts still land on the run — only fall back to the list if it never shows.
  const { runName, gaveUp } = useRunForJob(workspace, jobName, { attempts: 60, intervalMs: 500 });

  useEffect(() => {
    if (runName) {
      setJobName('');
      navigate(getAgentHardenerRunDetailsRoute(workspace, runName));
    } else if (gaveUp) {
      setJobName('');
      navigate(getAgentHardenerRunListRoute(workspace));
    }
  }, [runName, gaveUp, navigate, workspace]);

  return useAgentHardenerCreateJob({
    mutation: {
      onSuccess: (job) => {
        toast.success('War-game started — opening the run…');
        setJobName(job.name);
      },
      onError: () => toast.error('Failed to start the war-game.'),
    },
  });
};
