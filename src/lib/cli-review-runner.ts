/**
 * @fileoverview Minimal local CLI review runner helpers for executing external
 * review binaries with a confined output directory strictly outside the repo checkout.
 */

import fs from 'node:fs/promises';
import path from 'node:path';

import { PermanentFactoryError } from '../domain/errors.js';

/** Default external CLI reviewer binary name used by the `nbx-agent` review adapter. */
export const DEFAULT_REVIEW_BIN = 'nbx-agent' as const;

function hasControlBytes(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * Verifies fail-closed that `outDir` is a real non-symlink directory strictly outside
 * `checkoutDir` after resolving symlinks on both paths.
 */
export async function assertConfinedOutputDirOutsideCheckout(
  outDir: string,
  checkoutDir: string,
): Promise<{ readonly realOutDir: string; readonly realCheckoutDir: string }> {
  if (hasControlBytes(outDir) || hasControlBytes(checkoutDir)) {
    throw new PermanentFactoryError('Output and checkout paths must not contain control bytes');
  }
  let outLstat: Awaited<ReturnType<typeof fs.lstat>>;
  try {
    outLstat = await fs.lstat(outDir);
  } catch (err) {
    throw new PermanentFactoryError(`Confined output dir '${outDir}' unavailable`, { cause: err });
  }
  if (outLstat.isSymbolicLink() || !outLstat.isDirectory()) {
    throw new PermanentFactoryError(
      `Refusing output dir '${outDir}': must be non-symlink directory`,
    );
  }
  const [realOutDir, realCheckoutDir] = await Promise.all([
    fs.realpath(outDir),
    fs.realpath(checkoutDir),
  ]);
  const rel = path.relative(realCheckoutDir, realOutDir);
  if (
    realOutDir === path.parse(realOutDir).root ||
    realOutDir === realCheckoutDir ||
    rel === '' ||
    rel === '.' ||
    (!rel.startsWith(`..${path.sep}`) && rel !== '..' && !path.isAbsolute(rel))
  ) {
    throw new PermanentFactoryError(
      `Refusing output dir '${outDir}': escapes confinement against '${realCheckoutDir}'`,
    );
  }
  return { realOutDir, realCheckoutDir };
}
