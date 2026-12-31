/**
 * @fileoverview Pure GitHub repository slug splitting helper with strict Zod validation.
 */

import { PermanentFactoryError } from '../domain/errors.js';
import { repoSlugSchema } from '../domain/schemas.js';

/** Splits a validated `owner/repo` slug into `owner`, `name`, and lowercase `repoKey`. */
export function splitValidatedGithubRepoSlug(repo: string): {
  readonly owner: string;
  readonly name: string;
  readonly repoKey: string;
} {
  const parsed = repoSlugSchema.safeParse(repo);
  if (!parsed.success) {
    throw new PermanentFactoryError(`Invalid GitHub repository slug '${repo}'`);
  }
  const slug = parsed.data;
  const slashIdx = slug.indexOf('/');
  return {
    owner: slug.slice(0, slashIdx),
    name: slug.slice(slashIdx + 1),
    repoKey: slug.toLowerCase(),
  };
}
