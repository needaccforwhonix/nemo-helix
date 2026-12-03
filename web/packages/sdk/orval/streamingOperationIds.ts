// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

import { isRecord } from './utils';

const STREAMING_MEDIA_TYPES = new Set(['application/x-ndjson', 'text/event-stream']);

const isStreamingOperation = (operation: unknown): boolean => {
  if (!isRecord(operation) || !isRecord(operation.responses)) {
    return false;
  }
  return Object.values(operation.responses).some(
    (response) =>
      isRecord(response) &&
      isRecord(response.content) &&
      Object.keys(response.content).some((mediaType) => STREAMING_MEDIA_TYPES.has(mediaType))
  );
};

export const streamingOperationIds = (spec: unknown): string[] => {
  if (!isRecord(spec) || !isRecord(spec.paths)) {
    return [];
  }
  return Object.values(spec.paths)
    .filter(isRecord)
    .flatMap((pathItem) => Object.values(pathItem))
    .filter(isStreamingOperation)
    .flatMap((operation) =>
      isRecord(operation) && typeof operation.operationId === 'string'
        ? [operation.operationId]
        : []
    );
};
