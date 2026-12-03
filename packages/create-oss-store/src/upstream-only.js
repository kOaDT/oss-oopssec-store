import { rmSync } from "fs";
import { join } from "path";

const UPSTREAM_ONLY = [
  // Pushing the lab to a personal GitHub would schedule a daily docs deploy, try
  // to publish the CLI to npm without any secret, and comment on the learner's
  // own pull requests.
  ".github",
  // The review agent targets the upstream repository: its links, pull requests
  // and CI.
  ".claude",
];

export function removeUpstreamOnly(targetPath) {
  for (const entry of UPSTREAM_ONLY) {
    rmSync(join(targetPath, entry), { recursive: true, force: true });
  }
}
