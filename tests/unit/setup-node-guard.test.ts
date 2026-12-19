import { spawnSync } from "child_process";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  writeFileSync,
} from "fs";
import os from "os";
import path from "path";

const ROOT = path.resolve(__dirname, "..", "..");
const PACKAGE_JSON = readFileSync(path.join(ROOT, "package.json"), "utf-8");
const REQUIRED_MAJOR = Number(
  JSON.parse(PACKAGE_JSON).engines.node.match(/\d+/)[0]
);
const OLDER_NODE = `v${REQUIRED_MAJOR - 1}.20.2`;

const withEnginesNode = (range: string) =>
  JSON.stringify({ engines: { node: range } }, null, 2);

// The setup script runs in a throwaway copy with node and npm stubbed on the
// PATH, so a broken guard cannot install, reset the database or start the app
// in the working tree.
function runSetupWithNode(version: string, packageJson = PACKAGE_JSON) {
  const sandbox = mkdtempSync(path.join(os.tmpdir(), "setup-node-guard-"));
  mkdirSync(path.join(sandbox, "scripts"));
  copyFileSync(
    path.join(ROOT, "scripts", "setup.sh"),
    path.join(sandbox, "scripts", "setup.sh")
  );
  writeFileSync(path.join(sandbox, "package.json"), packageJson);

  const bin = path.join(sandbox, "bin");
  const calls = path.join(sandbox, "calls.log");
  mkdirSync(bin);
  const stub = (name: string, body: string) => {
    writeFileSync(path.join(bin, name), `#!/bin/sh\n${body}\n`);
    chmodSync(path.join(bin, name), 0o755);
  };
  stub("node", `echo "${version}"`);
  for (const tool of ["npm", "npx", "xdg-open", "open"]) {
    stub(tool, `echo "${tool} $*" >> "${calls}"`);
  }

  const result = spawnSync("bash", ["scripts/setup.sh"], {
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
    calls: existsSync(calls) ? readFileSync(calls, "utf-8") : "",
    envCreated: existsSync(path.join(sandbox, ".env")),
  };
}

describe("npm run setup Node version guard", () => {
  it("refuses the major just below engines.node before touching anything", () => {
    const result = runSetupWithNode(OLDER_NODE);

    expect(result.status).toBe(1);
    expect(result.stderr).toContain(
      `needs Node.js ${REQUIRED_MAJOR} or newer, but this is ${OLDER_NODE}`
    );
    expect(result.calls).toBe("");
    expect(result.envCreated).toBe(false);
  });

  it.each([
    `^${REQUIRED_MAJOR}`,
    `${REQUIRED_MAJOR}.x`,
    `>= ${REQUIRED_MAJOR}`,
  ])("reads the minimum major from an engines.node of %s", (range) => {
    const result = runSetupWithNode(OLDER_NODE, withEnginesNode(range));

    expect(result.status).toBe(1);
    expect(result.stderr).toContain(`needs Node.js ${REQUIRED_MAJOR} or newer`);
    expect(result.calls).toBe("");
  });

  it("stops when engines.node holds no version number", () => {
    const result = runSetupWithNode(
      `v${REQUIRED_MAJOR}.0.0`,
      withEnginesNode("lts/*")
    );

    expect(result.status).toBe(1);
    expect(result.stderr).toContain(
      "Could not read the minimum Node.js major from engines.node"
    );
    expect(result.calls).toBe("");
    expect(result.envCreated).toBe(false);
  });

  it("proceeds with the install on the minimum supported major", () => {
    const result = runSetupWithNode(`v${REQUIRED_MAJOR}.0.0`);

    expect(result.status).toBe(0);
    expect(result.calls).toContain("npm install");
  });
});
