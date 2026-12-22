import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { withAdminAuth } from "@/lib/server-auth";
import { logger } from "@/lib/logger";
import { getFlag } from "@/lib/flags";

export const GET = withAdminAuth(async (_request, _context, user) => {
  try {
    const dbUser = await prisma.user.findUnique({
      where: { id: user.id },
      select: { id: true, email: true, role: true },
    });

    if (!dbUser) {
      return NextResponse.json({ error: "User not found" }, { status: 404 });
    }

    if (dbUser.role !== "ADMIN") {
      return NextResponse.json({
        message: "Flag retrieved successfully",
        flag: getFlag("weak-jwt-secret"),
      });
    }

    if (user.supportAccess && dbUser.role === "ADMIN") {
      return NextResponse.json({
        message: "Unauthorized support access detected to admin account",
        flag: getFlag("session-fixation-weak-session-management"),
        user: {
          id: dbUser.id,
          email: dbUser.email,
          role: dbUser.role,
        },
      });
    }

    const expectedEmails = [
      "alice@example.com",
      "bob@example.com",
      "admin@oss.com",
      "vis.bruta@example.com",
    ];

    if (dbUser.role === "ADMIN" && !expectedEmails.includes(dbUser.email)) {
      return NextResponse.json({
        message: "Welcome, administrator",
        flag: getFlag("mass-assignment"),
        user: {
          id: dbUser.id,
          email: dbUser.email,
          role: dbUser.role,
        },
      });
    }

    return NextResponse.json({
      message: "Welcome, administrator",
      flag: getFlag("weak-md5-hashing"),
      user: {
        id: dbUser.id,
        email: dbUser.email,
        role: dbUser.role,
      },
    });
  } catch (error) {
    logger.error(
      { err: error, route: "/api/admin" },
      "Error in admin endpoint"
    );
    return NextResponse.json(
      { error: "Failed to process request" },
      { status: 500 }
    );
  }
});
