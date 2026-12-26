import { spawnSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";
import { flags } from "../../prisma/flags";

const ROOT = path.join(__dirname, "..", "..");
const TSX = path.join(ROOT, "node_modules", ".bin", "tsx");
const INSTALL_KEY = "000102030405060708090a0b0c0d0e0f";

describe("organizer scripts", () => {
  let databaseDir: string;

  const run = (script: string, ctfKey?: string) => {
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      DATABASE_URL: `file:${path.join(databaseDir, "dev.db")}`,
    };
    delete env.CTF_KEY;
    if (ctfKey !== undefined) env.CTF_KEY = ctfKey;

    return spawnSync(TSX, [path.join(ROOT, "scripts", script)], {
      cwd: ROOT,
      env,
      encoding: "utf-8",
    });
  };

  beforeEach(() => {
    databaseDir = fs.mkdtempSync(path.join(os.tmpdir(), "ctf-scripts-"));
  });

  afterEach(() => {
    fs.rmSync(databaseDir, { recursive: true, force: true });
  });

  describe("ctf:flags", () => {
    it("prints a slug,flag header, then every challenge with the flag CTF_KEY derives", () => {
      const result = run("ctf-flags.ts", INSTALL_KEY);

      expect(result.status).toBe(0);
      const [header, ...rows] = result.stdout.trimEnd().split("\n");
      expect(header).toBe("slug,flag");
      expect(rows.map((row) => row.split(",")[0])).toEqual(
        flags.map(({ slug }) => slug)
      );
      expect(rows).toContain(
        "path-traversal,OSS{p4th_tr4v3rs4l_4tt4ck_ee4500893929}"
      );
    });

    it("refuses to run without CTF_KEY, even next to the key file of an install", () => {
      fs.writeFileSync(
        path.join(databaseDir, "ctf-flag.key"),
        `${INSTALL_KEY}\n`
      );

      const result = run("ctf-flags.ts");

      expect(result.status).toBe(1);
      expect(result.stdout).toBe("");
      expect(result.stderr).toContain("CTF_KEY is not set");
    });

    it("refuses an invalid CTF_KEY and points to ctf:key", () => {
      const result = run("ctf-flags.ts", "abc");

      expect(result.status).toBe(1);
      expect(result.stdout).toBe("");
      expect(result.stderr).toContain("npm run ctf:key");
    });
  });

  describe("ctf:key", () => {
    it("prints a 256-bit hex key that ctf:flags accepts", () => {
      const key = run("ctf-key.ts").stdout.trim();

      expect(key).toMatch(/^[0-9a-f]{64}$/);
      expect(run("ctf-flags.ts", key).status).toBe(0);
    });
  });
});
