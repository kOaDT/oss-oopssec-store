import fs from "node:fs";
import path from "node:path";

/**
 * Finds a file of the repository root, outside this Astro project. Importing
 * across the package boundary would pull the file into `astro check`'s
 * program, so it is read from disk instead — anchored on whichever ancestor of
 * the cwd actually holds it, since the build runs from `docs/` under the npm
 * scripts and CI but from the root under a bare `astro build`.
 */
export function resolveRepoFile(...segments: string[]): string {
  const relative = path.join(...segments);
  let dir = process.cwd();
  for (let depth = 0; depth < 4; depth += 1) {
    const candidate = path.join(dir, relative);
    if (fs.existsSync(candidate)) return candidate;
    dir = path.dirname(dir);
  }
  throw new Error(`${relative}: not found in any ancestor of ${process.cwd()}`);
}
