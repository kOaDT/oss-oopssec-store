import { spawnSync } from "child_process";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "fs";
import os from "os";
import path from "path";

const ROOT = path.resolve(__dirname, "..", "..");

export const PACKAGE_JSON = readFileSync(
  path.join(ROOT, "package.json"),
  "utf-8"
);

interface SetupSandboxOptions {
  node: string;
  packageJson?: string;
  args?: string[];
  /** Files laid in the sandbox before the run, keyed by relative path. */
  files?: Record<string, string>;
}

const sandboxes: string[] = [];

export function removeSandboxes() {
  for (const sandbox of sandboxes.splice(0)) {
    rmSync(sandbox, { recursive: true, force: true });
  }
}

// The setup script runs in a throwaway copy with node and npm stubbed on the
// PATH, so a broken script cannot install, reset the database or start the
// app in the working tree.
export function runSetup({
  node,
  packageJson = PACKAGE_JSON,
  args = [],
  files = {},
}: SetupSandboxOptions) {
  const sandbox = mkdtempSync(path.join(os.tmpdir(), "setup-sandbox-"));
  sandboxes.push(sandbox);
  mkdirSync(path.join(sandbox, "scripts"));
  copyFileSync(
    path.join(ROOT, "scripts", "setup.sh"),
    path.join(sandbox, "scripts", "setup.sh")
  );
  writeFileSync(path.join(sandbox, "package.json"), packageJson);
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(sandbox, name)), { recursive: true });
    writeFileSync(path.join(sandbox, name), content);
  }

  const bin = path.join(sandbox, "bin");
  const calls = path.join(sandbox, "calls.log");
  mkdirSync(bin);
  const stub = (name: string, body: string) => {
    writeFileSync(path.join(bin, name), `#!/bin/sh\n${body}\n`);
    chmodSync(path.join(bin, name), 0o755);
  };
  stub("node", `echo "${node}"`);
  for (const tool of ["npm", "npx", "xdg-open", "open"]) {
    stub(tool, `echo "${tool} $*" >> "${calls}"`);
  }

  const result = spawnSync("bash", ["scripts/setup.sh", ...args], {
    cwd: sandbox,
    encoding: "utf8",
    env: { PATH: `${bin}:/usr/bin:/bin`, HOME: sandbox },
    timeout: 20000,
    killSignal: "SIGKILL",
  });
  // Without bash (native Windows) or on timeout, status is null: surface why.
  if (result.error) throw result.error;

  return {
    ...result,
    sandbox,
    calls: existsSync(calls) ? readFileSync(calls, "utf-8") : "",
    envCreated: existsSync(path.join(sandbox, ".env")),
  };
}
