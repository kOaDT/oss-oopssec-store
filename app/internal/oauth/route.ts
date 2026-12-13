import { NextResponse } from "next/server";

export function GET() {
  return new NextResponse("Forbidden", { status: 403 });
}
