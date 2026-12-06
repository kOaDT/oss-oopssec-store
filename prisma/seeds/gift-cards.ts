import type {
  GiftCard,
  PrismaClient,
  User,
} from "../../lib/generated/prisma/client";
import { generateGiftCardCode } from "../../lib/gift-card";

type GiftCardSeed = Omit<
  GiftCard,
  "code" | "buyerId" | "redeemedAt" | "redeemedById"
>;

const giftCard = {
  id: "gc-seeded-001",
  amount: 500,
  recipientEmail: "forgotten-friend@oopssec.store",
  message: "Happy birthday! Treat yourself to something nice. — Alice",
  status: "PENDING",
  createdAt: new Date("2025-01-15T10:42:33.456Z"),
} satisfies GiftCardSeed;

export async function seedGiftCards(
  prisma: PrismaClient,
  alice: Pick<User, "id">
) {
  const { id, ...details } = giftCard;
  const data = {
    ...details,
    code: generateGiftCardCode(giftCard.createdAt.getTime()),
    buyerId: alice.id,
  };

  await prisma.giftCard.upsert({
    where: { id },
    update: { ...data, redeemedAt: null, redeemedById: null },
    create: { id, ...data },
  });

  console.log(
    `Created seeded $500 gift card (recipient forgotten-friend@oopssec.store)`
  );
}
