/** Maximum UTF-8 bytes allocated to the unified diff in a review prompt. */
export const INLINE_DIFF_MAX_BYTES = 32 * 1024;

export function diffPreview(diff: string, limit = INLINE_DIFF_MAX_BYTES): string {
  if (Buffer.byteLength(diff) <= limit) {
    return diff;
  }
  const suffix = `\n...[diff truncated at ${limit} bytes]`;
  const budget = limit - Buffer.byteLength(suffix);
  if (budget <= 0) {
    return suffix.slice(0, limit);
  }
  const bytes = Buffer.from(diff);
  let end = budget;
  while (((bytes[end] ?? 0) & 0xc0) === 0x80) {
    end -= 1;
  }
  return bytes.subarray(0, end).toString('utf8') + suffix;
}
