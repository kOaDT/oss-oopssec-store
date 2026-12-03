import { spawnSync } from "child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "fs";
import os from "os";
import path from "path";
import { pathToFileURL } from "url";

const upstreamOnlyUrl = pathToFileURL(
  path.resolve(
    __dirname,
    "../../packages/create-oss-store/src/upstream-only.js"
  )
).href;

let clone: string;

beforeEach(() => {
  clone = mkdtempSync(path.join(os.tmpdir(), "create-oss-store-clone-"));
  for (const file of [
    ".github/workflows/test.yml",
    ".claude/agents/reviewer.md",
    "app/page.tsx",
  ]) {
    mkdirSync(path.dirname(path.join(clone, file)), { recursive: true });
    writeFileSync(path.join(clone, file), "");
  }
});

afterEach(() => {
  rmSync(clone, { recursive: true, force: true });
});

function removeUpstreamOnly(target: string) {
  const script = `
    import { removeUpstreamOnly } from ${JSON.stringify(upstreamOnlyUrl)};
    removeUpstreamOnly(${JSON.stringify(target)});
  `;
  const result = spawnSync(
    process.execPath,
    ["--input-type=module", "-e", script],
    { encoding: "utf8" }
  );
  expect(result.error).toBeUndefined();
  expect(result.stderr).toBe("");
  expect(result.status).toBe(0);
}

describe("create-oss-store removeUpstreamOnly", () => {
  it("removes the GitHub workflows from the cloned lab", () => {
    removeUpstreamOnly(clone);
    expect(existsSync(path.join(clone, ".github"))).toBe(false);
  });

  it("removes the review agent from the cloned lab", () => {
    removeUpstreamOnly(clone);
    expect(existsSync(path.join(clone, ".claude"))).toBe(false);
  });

  it("keeps the lab itself", () => {
    removeUpstreamOnly(clone);
    expect(existsSync(path.join(clone, "app", "page.tsx"))).toBe(true);
  });
});
