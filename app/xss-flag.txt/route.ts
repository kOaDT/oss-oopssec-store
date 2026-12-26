import { getFlag } from "@/lib/flags";

export function GET() {
  return new Response(`${getFlag("cross-site-scripting-xss")}\n`, {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
}
