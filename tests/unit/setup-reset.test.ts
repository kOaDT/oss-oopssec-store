import { existsSync, readdirSync, readFileSync } from "fs";
import path from "path";
import {
  PACKAGE_JSON,
  removeSandboxes,
  runSetup,
} from "../helpers/setup-sandbox";

const SUPPORTED_NODE = `v${JSON.parse(PACKAGE_JSON).engines.node.match(/\d+/)[0]}.0.0`;

const EXISTING_INSTALL = {
  "prisma/dev.db": "previous database",
  "prisma/ctf-flag.key": "previous key",
};

describe("npm run setup and the flag key", () => {
  afterEach(removeSandboxes);

  it("moves the key aside with the database backup on --reset, so the new database gets new flags", () => {
    const result = runSetup({
      node: SUPPORTED_NODE,
      args: ["--reset"],
      files: EXISTING_INSTALL,
    });

    expect(result.status).toBe(0);
    const prismaDir = path.join(result.sandbox, "prisma");
    expect(existsSync(path.join(prismaDir, "ctf-flag.key"))).toBe(false);

    const backups = readdirSync(prismaDir);
    const database = backups.find((name) => /^dev-backup-.*\.db$/.test(name));
    if (!database) throw new Error(`no database backup in ${backups}`);
    const key = path.join(
      prismaDir,
      database.replace(/\.db$/, "-ctf-flag.key")
    );
    expect(readFileSync(key, "utf-8")).toBe("previous key");
  });

  it("keeps the key when the existing database is kept", () => {
    const result = runSetup({ node: SUPPORTED_NODE, files: EXISTING_INSTALL });

    expect(result.status).toBe(0);
    expect(result.calls).toContain("npm run db:upgrade");
    expect(
      readFileSync(path.join(result.sandbox, "prisma", "ctf-flag.key"), "utf-8")
    ).toBe("previous key");
  });
});
