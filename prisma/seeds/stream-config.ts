import type {
  PrismaClient,
  StreamConfig,
} from "../../lib/generated/prisma/client";
import { OFFICIAL_VIDEO_ID, STREAM_DEFAULTS } from "../../lib/live-stream";

type StreamConfigSeed = Omit<StreamConfig, "id" | "updatedAt">;

const streamConfig = {
  ...STREAM_DEFAULTS,
  isLive: true,
  hijacked: false,
} satisfies StreamConfigSeed;

export async function seedStreamConfig(prisma: PrismaClient) {
  const existingStreamConfig = await prisma.streamConfig.findFirst();
  if (!existingStreamConfig) {
    await prisma.streamConfig.create({
      data: streamConfig,
    });
    console.log("Created OopsSec Live stream config");
  } else {
    await prisma.streamConfig.update({
      where: { id: existingStreamConfig.id },
      data: { liveVideoId: OFFICIAL_VIDEO_ID, hijacked: false },
    });
    console.log("Reset OopsSec Live stream config");
  }
}
