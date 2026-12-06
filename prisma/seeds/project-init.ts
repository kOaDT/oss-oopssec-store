import type {
  PrismaClient,
  ProjectInit,
} from "../../lib/generated/prisma/client";

type ProjectInitSeed = Partial<ProjectInit>;

const projectInit = {} satisfies ProjectInitSeed;

export async function seedProjectInit(prisma: PrismaClient) {
  const existingProjectInit = await prisma.projectInit.findFirst();
  if (!existingProjectInit) {
    await prisma.projectInit.create({
      data: projectInit,
    });
    console.log("Created project initialization timestamp");
  } else {
    console.log("Project initialization already exists, skipping");
  }
}
