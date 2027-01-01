/**
 * @fileoverview Single-source package version constant shared across CLI commands,
 * help output, and the self-updater.
 */

import packageJson from '../package.json' with { type: 'json' };

/** Published `@badmachines/bmf` package version. */
export const BMF_PACKAGE_VERSION: string = packageJson.version;
