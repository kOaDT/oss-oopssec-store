import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "fs";
import os from "os";
import path from "path";

describe("getCtfKey", () => {
  const originalEnv = {
    CTF_KEY: process.env.CTF_KEY,
    DATABASE_URL: process.env.DATABASE_URL,
  };
  let dataDir: string;

  const keyFile = () => path.join(dataDir, "ctf-flag.key");

  const loadGetCtfKey = async () => {
    jest.resetModules();
    return (await import("../../lib/ctf-key")).getCtfKey;
  };

  beforeEach(() => {
    dataDir = mkdtempSync(path.join(os.tmpdir(), "ctf-key-"));
    process.env.DATABASE_URL = `file:${path.join(dataDir, "dev.db")}`;
    delete process.env.CTF_KEY;
  });

  afterEach(() => {
    for (const [name, value] of Object.entries(originalEnv)) {
      if (value !== undefined) process.env[name] = value;
      else delete process.env[name];
    }
    jest.resetModules();
    rmSync(dataDir, { recursive: true, force: true });
  });

  it("generates a 256-bit key next to the database on first use, readable by its owner only", async () => {
    const key = (await loadGetCtfKey())();

    expect(key).toHaveLength(32);
    expect(readFileSync(keyFile(), "utf-8").trim()).toBe(key.toString("hex"));
    expect(statSync(keyFile()).mode & 0o777).toBe(0o600);
  });

  it("reads the same key back on the next start, so flags survive a restart", async () => {
    const first = (await loadGetCtfKey())();
    const second = (await loadGetCtfKey())();

    expect(second.equals(first)).toBe(true);
  });

  it("takes CTF_KEY over the key file, whatever its case, and leaves no file behind", async () => {
    process.env.CTF_KEY = "00112233445566778899AABBCCDDEEFF";

    const key = (await loadGetCtfKey())();

    expect(key.toString("hex")).toBe("00112233445566778899aabbccddeeff");
    expect(existsSync(keyFile())).toBe(false);
  });

  it("treats a blank CTF_KEY as unset", async () => {
    process.env.CTF_KEY = "  ";

    (await loadGetCtfKey())();

    expect(existsSync(keyFile())).toBe(true);
  });

  it.each([
    ["shorter than 128 bits", "00112233445566778899aabbccddee"],
    ["of an odd length", "00112233445566778899aabbccddeeff0"],
    ["that is not hexadecimal", "ctf2026-ctf2026-ctf2026-ctf2026!"],
  ])("refuses a CTF_KEY %s", async (_case, value) => {
    process.env.CTF_KEY = value;
    const getCtfKey = await loadGetCtfKey();

    expect(() => getCtfKey()).toThrow("CTF_KEY must be");
  });

  it("refuses a key file that holds no valid key, naming the file", async () => {
    writeFileSync(keyFile(), "\n");
    const getCtfKey = await loadGetCtfKey();

    expect(() => getCtfKey()).toThrow(keyFile());
  });
});
