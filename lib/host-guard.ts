import { isIP } from "node:net";

function hostnameOf(host: string): string {
  if (host.startsWith("[")) {
    const end = host.indexOf("]");
    return end === -1 ? "" : host.slice(1, end);
  }
  return host.split(":")[0];
}

// IP literals pass: DNS rebinding needs a hostname the attacker controls.
export function isAllowedHost(host: string | undefined): boolean {
  if (!host) return false;
  const hostname = hostnameOf(host).toLowerCase();
  return hostname === "localhost" || isIP(hostname) !== 0;
}
