import crypto from "crypto";
import fs from "fs";
import path from "path";
import { getDatabaseUrl } from "./database";

/**
 * Key every flag suffix is derived from. `CTF_KEY` sets it, so an organizer
 * controls the flags. Otherwise each install generates its own on first use
 * and keeps it next to the database, where a database reset rotates it.
 */

const KEY_FILE_NAME = "ctf-flag.key";
const GENERATED_KEY_BYTES = 32;
// One solved flag is enough to test key guesses offline, hence the floor.
const KEY_PATTERN = /^(?:[0-9a-f]{2}){16,}$/i;

let cachedKey: Buffer | null = null;

export function generateCtfKey(): string {
  return crypto.randomBytes(GENERATED_KEY_BYTES).toString("hex");
}

function getKeyFilePath(): string {
  const databaseFile = getDatabaseUrl().replace(/^file:/, "");
  return path.join(path.dirname(databaseFile), KEY_FILE_NAME);
}

function readOrCreateKeyFile(): Buffer {
  const keyPath = getKeyFilePath();

  if (!fs.existsSync(keyPath)) {
    fs.mkdirSync(path.dirname(keyPath), { recursive: true });
    try {
      fs.writeFileSync(keyPath, `${generateCtfKey()}\n`, {
        flag: "wx",
        mode: 0o600,
      });
    } catch (error) {
      // Another process created it first: its key is the one to use.
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    }
  }

  const stored = fs.readFileSync(keyPath, "utf-8").trim();
  if (!KEY_PATTERN.test(stored)) {
    throw new Error(
      `${keyPath} does not hold a valid flag key. Delete it and restart to generate a new one: every flag value will change.`
    );
  }
  return Buffer.from(stored, "hex");
}

function parseConfiguredKey(value: string): Buffer {
  if (!KEY_PATTERN.test(value)) {
    throw new Error(
      "CTF_KEY must be an even number of hexadecimal characters, at least 32 (128 bits). Generate one with: npm run ctf:key"
    );
  }
  return Buffer.from(value, "hex");
}

export function getCtfKey(): Buffer {
  if (!cachedKey) {
    const configured = process.env.CTF_KEY?.trim();
    cachedKey = configured
      ? parseConfiguredKey(configured)
      : readOrCreateKeyFile();
  }
  return cachedKey;
}
