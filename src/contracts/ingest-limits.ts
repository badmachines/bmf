/**
 * @fileoverview Shared wire constants and limits for transcript/archive MCP ingest uploads.
 */

/** MCP extension URI advertising Zstd Parquet archive support. */
export const MCP_ARCHIVE_PARQUET_EXTENSION_URI = 'io.badmachines/archive-parquet-v1';

/** Default maximum allowed byte length for a signed direct upload payload (25 MiB). */
export const DEFAULT_MAX_SIGNED_UPLOAD_BYTES = 25 * 1024 * 1024;

/** Maximum number of files submitted in a single ingest batch. */
export const MAX_INGEST_FILES_BATCH_SIZE = 50;
