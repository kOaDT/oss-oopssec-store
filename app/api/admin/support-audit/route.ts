import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { withAdminAuth } from "@/lib/server-auth";
import { logger } from "@/lib/logger";
import { getFlag } from "@/lib/flags";

export const GET = withAdminAuth(async (_request, _context, user) => {
  try {
    const supportTokens = await prisma.supportAccessToken.findMany({
      orderBy: { createdAt: "desc" },
      take: 50,
      include: {
        user: {
          select: {
            email: true,
            role: true,
          },
        },
      },
    });

    const auditData = {
      tokens: supportTokens.map((t) => ({
        id: t.id,
        email: t.email,
        userRole: t.user.role,
        createdAt: t.createdAt,
        expiresAt: t.expiresAt,
        revoked: t.revoked,
      })),
      totalCount: supportTokens.length,
    };

    if (user.supportAccess) {
      return NextResponse.json({
        ...auditData,
        securityAlert: {
          message: "Unauthorized support access detected to admin account",
          flag: getFlag("session-fixation-weak-session-management"),
        },
      });
    }

    return NextResponse.json(auditData);
  } catch (error) {
    logger.error(
      { err: error, route: "/api/admin/support-audit" },
      "Error fetching support audit"
    );
    return NextResponse.json(
      { error: "Failed to fetch support audit data" },
      { status: 500 }
    );
  }
});
