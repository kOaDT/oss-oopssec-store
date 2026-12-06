import type {
  PrismaClient,
  VisitorLog,
} from "../../lib/generated/prisma/client";

type VisitorLogSeed = Pick<VisitorLog, "ip" | "userAgent" | "path">;

const visitorLogs = [
  {
    ip: "192.168.1.100",
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    path: "/",
  },
  {
    ip: "192.168.1.101",
    userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/537.36",
    path: "/products/search",
  },
  {
    ip: "192.168.1.102",
    userAgent:
      "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0 AppleWebKit/537.36",
    path: "/cart",
  },
  {
    ip: "192.168.1.100",
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    path: "/checkout",
  },
  {
    ip: "192.168.1.103",
    userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X)",
    path: "/",
  },
  {
    ip: "192.168.1.104",
    userAgent: "Mozilla/5.0 (Linux; Android 14; SM-G991B) AppleWebKit/537.36",
    path: "/products/search",
  },
  {
    ip: "192.168.1.100",
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    path: "/order",
  },
  {
    ip: "192.168.1.105",
    userAgent: "curl/8.0.0",
    path: "/api/products",
  },
] satisfies VisitorLogSeed[];

export async function seedVisitorLogs(prisma: PrismaClient) {
  const existingVisitorLogs = await prisma.visitorLog.findFirst();

  if (!existingVisitorLogs) {
    await prisma.visitorLog.createMany({
      data: visitorLogs,
    });

    console.log(`Created ${visitorLogs.length} visitor logs`);
  } else {
    console.log("Visitor logs already exist, skipping visitor log creation");
  }
}
