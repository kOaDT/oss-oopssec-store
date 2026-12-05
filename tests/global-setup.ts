import { execSync } from "child_process";
import dotenv from "dotenv";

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

  execSync("npx tsx prisma/seed.ts", { stdio: "ignore" });
}
