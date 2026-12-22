import { execSync } from "child_process";
import dotenv from "dotenv";
import { getFlag } from "../lib/flags";

export default async function globalSetup() {
  dotenv.config();
  if (process.env.SKIP_SERVER_CHECK === "1") {
    return;
  }

  const baseUrl = process.env.TEST_BASE_URL || "http://localhost:3000";

  try {
    const response = await fetch(baseUrl, { method: "HEAD" });
    if (!response.ok && response.status !== 308) {
      throw new Error(`Server responded with status ${response.status}`);
    }
  } catch (error) {
    throw new Error(
      `Test server is not running at ${baseUrl}. Start it with "npm run build && npm start" before running tests.\n${error}`
    );
  }

  // Every flag assertion compares against a value derived here: a server on
  // another key would fail them all, one by one.
  const served = await fetch(`${baseUrl}/xss-flag.txt`).then((res) =>
    res.text()
  );
  if (served.trim() !== getFlag("cross-site-scripting-xss")) {
    throw new Error(
      `The server at ${baseUrl} derives its flags from another key than the tests. Start both with the same CTF_KEY, or with the same DATABASE_URL so that they share the key file of the install.`
    );
  }

  execSync("npx tsx prisma/seed.ts", { stdio: "ignore" });
}
