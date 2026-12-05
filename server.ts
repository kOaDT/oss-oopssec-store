import { createServer } from "node:http";
import { isAllowedHost } from "./lib/host-guard";

// Same default as `next start`. React picks its build when `next` first loads it, so set it before the import.
Object.assign(process.env, { NODE_ENV: process.env.NODE_ENV || "production" });

async function main() {
  const hostname = process.argv[2];
  if (!hostname) throw new Error("Usage: tsx server.ts <hostname>");

  const port = Number(process.env.PORT || 3000);
  if (!Number.isInteger(port) || port <= 0) {
    throw new Error(
      `PORT must be a positive integer, got "${process.env.PORT}"`
    );
  }

  const { default: next } = await import("next");
  const app = next({ dev: false, hostname, port });
  const handle = app.getRequestHandler();
  await app.prepare();

  // Not in Next middleware: next@15.2.2 is pinned for CVE-2025-29927, and x-middleware-subrequest skips it.
  createServer((req, res) => {
    if (!isAllowedHost(req.headers.host)) {
      res.writeHead(421, { "Content-Type": "text/plain" });
      res.end(
        `Misdirected Request: open the lab at http://localhost:${port}\n`
      );
      return;
    }
    handle(req, res);
  }).listen(port, hostname, () => {
    const shown = hostname === "0.0.0.0" ? "localhost" : hostname;
    console.log(`> OopsSec Store ready on http://${shown}:${port}`);
  });
}

main();
