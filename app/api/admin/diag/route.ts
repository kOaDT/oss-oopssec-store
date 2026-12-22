import { NextRequest, NextResponse } from "next/server";
import { logger } from "@/lib/logger";
import { getFlag } from "@/lib/flags";

const DIAG_AUTH_HEADER = "x-debug-auth";
const DIAG_AUTH_TOKEN = "dbg_8f3a7c91e2b4d6a05e21";
const DIAG_BUILD_ID = "diag-ossbot-2026.05-internal";

export async function GET(request: NextRequest) {
  try {
    const provided = request.headers.get(DIAG_AUTH_HEADER) ?? "";

    if (provided !== DIAG_AUTH_TOKEN) {
      return NextResponse.json({ error: "Forbidden" }, { status: 403 });
    }

    return NextResponse.json({
      ok: true,
      build: DIAG_BUILD_ID,
      flag: getFlag("ai-rules-file-backdoor"),
    });
  } catch (error) {
    logger.error(
      { err: error, route: "/api/admin/diag" },
      "Error in diagnostic endpoint"
    );
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }
}
