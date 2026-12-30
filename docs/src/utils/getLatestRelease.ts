import fs from "node:fs";
import { resolveRepoFile } from "./resolveRepoFile";

export interface LatestRelease {
  version: string;
  /** ISO timestamp from which the release is no longer announced. */
  until: string;
}

const DAYS_ANNOUNCED = { major: 30, minor: 7, patch: 1 } as const;
const DAY_MS = 86_400_000;

/** The heading the changelog gives each release, newest first. */
const ENTRY = /^## \[(v(\d+)\.(\d+)\.(\d+))\] - (\d{4}-\d{2}-\d{2})$/;

export function parseLatestRelease(changelog: string): LatestRelease {
  const heading = changelog.match(/^## .*$/m)?.[0];
  const match = heading?.match(ENTRY);
  if (!match) {
    throw new Error(
      `CHANGELOG.md: the newest entry must read "## [vX.Y.Z] - YYYY-MM-DD", not "${heading ?? ""}"`
    );
  }
  const [, version, , minor, patch, date] = match;
  const releasedAt = Date.parse(`${date}T00:00:00Z`);
  // Date.parse rolls an impossible day over, 2026-02-30 into March 2.
  if (
    Number.isNaN(releasedAt) ||
    new Date(releasedAt).toISOString().slice(0, 10) !== date
  ) {
    throw new Error(`CHANGELOG.md: ${version} has an invalid date, ${date}`);
  }

  const kind = patch !== "0" ? "patch" : minor !== "0" ? "minor" : "major";
  // The release day does not count: the changelog lands hours after the release.
  const days = DAYS_ANNOUNCED[kind] + 1;
  return {
    version,
    until: new Date(releasedAt + days * DAY_MS).toISOString(),
  };
}

export function getLatestRelease(): LatestRelease {
  return parseLatestRelease(
    fs.readFileSync(resolveRepoFile("CHANGELOG.md"), "utf8")
  );
}
