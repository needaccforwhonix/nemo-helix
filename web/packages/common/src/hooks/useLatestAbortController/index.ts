// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useMemo, useRef } from 'react';

export interface LatestAbortController {
  renew: () => AbortController;
  abort: () => void;
  isCurrent: (controller: AbortController) => boolean;
}

export const useLatestAbortController = (): LatestAbortController => {
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => () => controllerRef.current?.abort(), []);

  const renew = useCallback(() => {
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    return controller;
  }, []);

  const abort = useCallback(() => {
    controllerRef.current?.abort();
  }, []);

  const isCurrent = useCallback(
    (controller: AbortController) => controllerRef.current === controller,
    []
  );

  return useMemo(() => ({ renew, abort, isCurrent }), [renew, abort, isCurrent]);
};
