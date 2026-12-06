import type { Coupon, PrismaClient } from "../../lib/generated/prisma/client";

type CouponSeed = Pick<Coupon, "code" | "discount" | "maxUses" | "usedCount">;

const coupons = [
  {
    code: "FLASHSALE",
    discount: 0.5,
    maxUses: 1,
    usedCount: 0,
  },
] satisfies CouponSeed[];

export async function seedCoupons(prisma: PrismaClient) {
  for (const coupon of coupons) {
    await prisma.coupon.upsert({
      where: { code: coupon.code },
      update: { usedCount: coupon.usedCount },
      create: coupon,
    });

    console.log(`Created ${coupon.code} coupon`);
  }
}
