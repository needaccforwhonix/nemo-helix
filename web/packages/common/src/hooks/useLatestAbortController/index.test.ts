// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

import { useLatestAbortController } from '@nemo/common/src/hooks/useLatestAbortController';
import { renderHook } from '@testing-library/react';

describe('useLatestAbortController', () => {
  it('aborts the previous controller when renewed', () => {
    const { result } = renderHook(() => useLatestAbortController());

    const first = result.current.renew();
    const second = result.current.renew();

    expect(first.signal.aborted).toBe(true);
    expect(second.signal.aborted).toBe(false);
    expect(result.current.isCurrent(first)).toBe(false);
    expect(result.current.isCurrent(second)).toBe(true);
  });

  it('aborts the current controller on demand', () => {
    const { result } = renderHook(() => useLatestAbortController());

    const controller = result.current.renew();
    result.current.abort();

    expect(controller.signal.aborted).toBe(true);
  });

  it('returns the same object across renders', () => {
    const { result, rerender } = renderHook(() => useLatestAbortController());

    const first = result.current;
    rerender();

    expect(result.current).toBe(first);
  });

  it('aborts the current controller on unmount', () => {
    const { result, unmount } = renderHook(() => useLatestAbortController());

    const controller = result.current.renew();
    unmount();

    expect(controller.signal.aborted).toBe(true);
  });
});
