import { prisma } from "./seed-client";
import { seedChallengeData } from "./challenge-data";
import { seedAddresses } from "./seeds/addresses";
import { seedUsers } from "./seeds/users";
import { seedProducts } from "./seeds/products";
import { seedReviews } from "./seeds/reviews";
import { seedOrders } from "./seeds/order";
import { seedVisitorLogs } from "./seeds/visitor-logs";
import { seedWishlists } from "./seeds/wishlist";
import { seedCoupons } from "./seeds/coupons";
import { seedStreamConfig } from "./seeds/stream-config";
import { seedGiftCards } from "./seeds/gift-cards";
import { seedSupplierOrders } from "./seeds/supplier-orders";
import { seedProjectInit } from "./seeds/project-init";
import { seedPartnerKeys } from "./seeds/partner-keys";

/**
 * Seed data and logic live in prisma/seeds/, one module per model group.
 * Database modules export seedX(prisma, deps), called here in dependency order;
 * seedPartnerKeys() is the exception and takes no arguments.
 * Update the relevant module to change demo data. New rows a challenge needs
 * belong in seedChallengeData (prisma/challenge-data.ts): db:upgrade replays
 * only that function, not the full seed or the modules in prisma/seeds/.
 * Modules that read flags (wishlists, supplier orders) must run after
 * seedChallengeData.
 */
async function main() {
  console.log("Seeding database...");

  const { aliceAddress, bobAddress, visBrutaAddress } =
    await seedAddresses(prisma);

  const { alice, bob, admin } = await seedUsers(prisma, {
    aliceAddress,
    bobAddress,
    visBrutaAddress,
  });

  const allProducts = await seedProducts(prisma);
  await seedReviews(prisma, { products: allProducts, alice, bob });

  await seedChallengeData(prisma);

  await seedOrders(prisma, { products: allProducts, bob, bobAddress });

  await seedVisitorLogs(prisma);

  await seedWishlists(prisma, { products: allProducts, alice, bob, admin });

  await seedCoupons(prisma);

  await seedStreamConfig(prisma);

  await seedGiftCards(prisma, alice);

  await seedSupplierOrders(prisma);

  seedPartnerKeys();

  // Last: the boot guard reads this row as proof the seed ran to completion, so
  // a seed that dies halfway must not leave it behind.
  await seedProjectInit(prisma);

  console.log("Seeding completed!");
}

main()
  .catch((e) => {
    console.error(e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
