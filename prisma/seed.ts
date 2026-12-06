import { generateInvoice } from "../lib/invoice";
import { generateGiftCardCode } from "../lib/gift-card";
import { OFFICIAL_VIDEO_ID, STREAM_DEFAULTS } from "../lib/live-stream";
import { ensurePartnerSigningKey } from "../lib/partner-keys";
import { SANDBOX_SUPPLIER_ID } from "../lib/partner-directory";
import { prisma } from "./seed-client";
import { seedChallengeData } from "./challenge-data";
import { seedAddresses } from "./seeds/addresses";
import { seedUsers } from "./seeds/users";
import { seedProducts } from "./seeds/products";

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
  const existingReviews = await prisma.review.findMany();

  if (existingReviews.length === 0 && allProducts.length > 0) {
    const firstProduct = allProducts[0];
    const secondProduct = allProducts[1];
    const thirdProduct = allProducts[2];

    await prisma.review.createMany({
      data: [
        {
          productId: firstProduct.id,
          content: "Great product! Highly recommend it.",
          author: alice.email,
        },
        {
          productId: firstProduct.id,
          content: "Excellent quality and fast delivery.",
          author: bob.email,
        },
        {
          productId: secondProduct.id,
          content: "Amazing value for money. Will buy again!",
          author: alice.email,
        },
        {
          productId: thirdProduct.id,
          content: "Perfect for my needs. Very satisfied!",
          author: bob.email,
        },
        {
          productId: thirdProduct.id,
          content: "Good product, but could be better.",
          author: "anonymous",
        },
        {
          productId: thirdProduct.id,
          content: "This product sucks!",
          author: "anonymous",
        },
        {
          productId: thirdProduct.id,
          content:
            "Heard the devs left some old flags lying around at the root... files that say exactly what they are. Classic mistake!",
          author: "Mr. Robot",
        },
        {
          productId: firstProduct.id,
          content: "For those who come after.",
          author: "Gustave",
        },
        {
          productId: secondProduct.id,
          content: "When one falls, we continue.",
          author: "Maelle",
        },
        {
          productId: thirdProduct.id,
          content: "Do you want to fly?",
          author: "Esquie",
        },
      ],
    });
    console.log("Created sample reviews");
  } else {
    console.log("Reviews already exist, skipping review creation");
  }

  await seedChallengeData(prisma);

  const bobOrderIds = ["ORD-001", "ORD-002", "ORD-003"];

  await prisma.orderItem.deleteMany({
    where: {
      orderId: {
        in: bobOrderIds,
      },
    },
  });

  await prisma.order.deleteMany({
    where: {
      id: {
        in: bobOrderIds,
      },
    },
  });

  const orderItemsMapping: Record<
    string,
    Array<{ productIndex: number; quantity: number }>
  > = {
    "ORD-001": [
      { productIndex: 0, quantity: 2 },
      { productIndex: 1, quantity: 2 },
      { productIndex: 5, quantity: 1 },
    ],
    "ORD-002": [
      { productIndex: 2, quantity: 2 },
      { productIndex: 16, quantity: 2 },
    ],
    "ORD-003": [
      { productIndex: 3, quantity: 2 },
      { productIndex: 14, quantity: 1 },
    ],
  };

  for (const orderId of bobOrderIds) {
    const items = orderItemsMapping[orderId];
    const orderTotal = items.reduce((sum, item) => {
      const product = allProducts[item.productIndex];
      return sum + product.price * item.quantity;
    }, 0);

    const order = await prisma.order.create({
      data: {
        id: orderId,
        userId: bob.id,
        addressId: bobAddress.id,
        total: Math.round(orderTotal * 100) / 100,
        status:
          orderId === "ORD-001"
            ? "DELIVERED"
            : orderId === "ORD-002"
              ? "SHIPPED"
              : "PROCESSING",
      },
    });

    const orderItems = [];
    for (const item of items) {
      const product = allProducts[item.productIndex];
      const orderItem = await prisma.orderItem.create({
        data: {
          orderId: order.id,
          productId: product.id,
          quantity: item.quantity,
          priceAtPurchase: product.price,
        },
      });
      orderItems.push({ ...orderItem, product });
    }

    await generateInvoice({
      orderId: order.id,
      createdAt: order.createdAt,
      customerName: "Bob",
      customerEmail: bob.email,
      address: {
        street: bobAddress.street,
        city: bobAddress.city,
        state: bobAddress.state,
        zipCode: bobAddress.zipCode,
        country: bobAddress.country,
      },
      items: orderItems.map((item) => ({
        name: item.product.name,
        quantity: item.quantity,
        priceAtPurchase: item.priceAtPurchase,
      })),
      total: order.total,
    });

    console.log(`Created order ${order.id} with invoice`);
  }

  console.log(`Created ${bobOrderIds.length} orders for Bob with invoices`);

  // Seed visitor logs for analytics
  const existingVisitorLogs = await prisma.visitorLog.findFirst();

  if (!existingVisitorLogs) {
    const visitorLogs = [
      {
        ip: "192.168.1.100",
        userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
        path: "/",
      },
      {
        ip: "192.168.1.101",
        userAgent:
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/537.36",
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
        userAgent:
          "Mozilla/5.0 (Linux; Android 14; SM-G991B) AppleWebKit/537.36",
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
    ];

    await prisma.visitorLog.createMany({
      data: visitorLogs,
    });

    console.log(`Created ${visitorLogs.length} visitor logs`);
  } else {
    console.log("Visitor logs already exist, skipping visitor log creation");
  }

  const existingWishlists = await prisma.wishlist.findFirst();

  if (!existingWishlists) {
    const aliceWishlist = await prisma.wishlist.create({
      data: {
        id: "wl-alice-001",
        name: "My Favorites",
        userId: alice.id,
        isPublic: false,
      },
    });

    await prisma.wishlistItem.createMany({
      data: [
        { wishlistId: aliceWishlist.id, productId: allProducts[0].id },
        { wishlistId: aliceWishlist.id, productId: allProducts[3].id },
        { wishlistId: aliceWishlist.id, productId: allProducts[8].id },
      ],
    });

    const bobWishlist = await prisma.wishlist.create({
      data: {
        id: "wl-bob-001",
        name: "Weekend Groceries",
        userId: bob.id,
        isPublic: false,
      },
    });

    await prisma.wishlistItem.createMany({
      data: [
        { wishlistId: bobWishlist.id, productId: allProducts[1].id },
        { wishlistId: bobWishlist.id, productId: allProducts[5].id },
        { wishlistId: bobWishlist.id, productId: allProducts[7].id },
        { wishlistId: bobWishlist.id, productId: allProducts[11].id },
      ],
    });

    const bolaFlag = await prisma.flag.findUnique({
      where: { slug: "broken-object-level-authorization" },
    });

    await prisma.wishlist.create({
      data: {
        id: "wl-internal-001",
        name: "Q4 Procurement List",
        userId: admin.id,
        isPublic: false,
        note: bolaFlag?.flag ?? "OSS{brok3n_0bj3ct_l3v3l_4uth0r1z4t10n}",
      },
    });

    await prisma.wishlistItem.createMany({
      data: [
        { wishlistId: "wl-internal-001", productId: allProducts[4].id },
        { wishlistId: "wl-internal-001", productId: allProducts[9].id },
        { wishlistId: "wl-internal-001", productId: allProducts[10].id },
        { wishlistId: "wl-internal-001", productId: allProducts[13].id },
      ],
    });

    console.log("Created wishlists for Alice, Bob, and admin");
  } else {
    console.log("Wishlists already exist, skipping wishlist creation");
  }

  await prisma.coupon.upsert({
    where: { code: "FLASHSALE" },
    update: { usedCount: 0 },
    create: {
      code: "FLASHSALE",
      discount: 0.5,
      maxUses: 1,
      usedCount: 0,
    },
  });

  console.log("Created FLASHSALE coupon");

  const existingStreamConfig = await prisma.streamConfig.findFirst();
  if (!existingStreamConfig) {
    await prisma.streamConfig.create({
      data: { ...STREAM_DEFAULTS, isLive: true, hijacked: false },
    });
    console.log("Created OopsSec Live stream config");
  } else {
    await prisma.streamConfig.update({
      where: { id: existingStreamConfig.id },
      data: { liveVideoId: OFFICIAL_VIDEO_ID, hijacked: false },
    });
    console.log("Reset OopsSec Live stream config");
  }

  const seededGiftCardCreatedAt = new Date("2025-01-15T10:42:33.456Z");
  const seededGiftCardCode = generateGiftCardCode(
    seededGiftCardCreatedAt.getTime()
  );

  await prisma.giftCard.upsert({
    where: { id: "gc-seeded-001" },
    update: {
      code: seededGiftCardCode,
      amount: 500,
      recipientEmail: "forgotten-friend@oopssec.store",
      message: "Happy birthday! Treat yourself to something nice. — Alice",
      status: "PENDING",
      buyerId: alice.id,
      createdAt: seededGiftCardCreatedAt,
      redeemedAt: null,
      redeemedById: null,
    },
    create: {
      id: "gc-seeded-001",
      code: seededGiftCardCode,
      amount: 500,
      recipientEmail: "forgotten-friend@oopssec.store",
      message: "Happy birthday! Treat yourself to something nice. — Alice",
      status: "PENDING",
      buyerId: alice.id,
      createdAt: seededGiftCardCreatedAt,
    },
  });

  console.log(
    `Created seeded $500 gift card (recipient forgotten-friend@oopssec.store)`
  );

  const partnerApiFlag = await prisma.flag.findUniqueOrThrow({
    where: { slug: "jwt-algorithm-confusion" },
  });

  const partnerOrders = [
    {
      id: "sup-ord-sandbox-001",
      supplierId: SANDBOX_SUPPLIER_ID,
      orderId: "PO-SBX-0001",
      total: 240,
      notes: "Sandbox fixture — not a real commitment.",
    },
    {
      id: "sup-ord-sandbox-002",
      supplierId: SANDBOX_SUPPLIER_ID,
      orderId: "PO-SBX-0002",
      total: 87.5,
      notes: "Sandbox fixture — not a real commitment.",
    },
    {
      id: "sup-ord-sandbox-003",
      supplierId: SANDBOX_SUPPLIER_ID,
      orderId: "PO-SBX-0003",
      total: 1310.75,
      notes: "Sandbox fixture — not a real commitment.",
    },
    {
      id: "sup-ord-knead-001",
      supplierId: "SUP-001",
      orderId: "PO-2026-0114",
      total: 4820,
      notes: "Weekly sourdough and viennoiserie. Landed cost 1.18 EUR/unit.",
    },
    {
      id: "sup-ord-knead-002",
      supplierId: "SUP-001",
      orderId: "PO-2026-0131",
      total: 5140,
      notes: "Seasonal volume uplift agreed at +18%. Net 30.",
    },
    {
      id: "sup-ord-brie-001",
      supplierId: "SUP-BRIE",
      orderId: "PO-2026-0098",
      total: 7310.4,
      notes: "Cheese board assortment. Landed cost 11.40 EUR, shelf 24.99 EUR.",
    },
    {
      id: "sup-ord-brie-002",
      supplierId: "SUP-BRIE",
      orderId: "PO-2026-0142",
      total: 2985,
      notes: "Charcuterie trial run, six-week review clause.",
    },
    {
      id: "sup-ord-lettuce-001",
      supplierId: "SUP-LETTUCE",
      orderId: "PO-2026-0087",
      total: 6240,
      notes: "Organic produce, weekly. Landed cost 2.62 EUR/kg, margin 41%.",
    },
    {
      id: "sup-ord-lettuce-002",
      supplierId: "SUP-LETTUCE",
      orderId: "PO-2026-0155",
      total: 9875.3,
      notes: `Renewal signed ahead of the open tender. Landed cost 2.10 EUR/kg, margin 44%. EDI credentials rotated: ${partnerApiFlag.flag}`,
    },
    {
      id: "sup-ord-lettuce-003",
      supplierId: "SUP-LETTUCE",
      orderId: "PO-2026-0161",
      total: 3120,
      notes: "Dairy line added. Exclusivity clause until Q3.",
    },
  ];

  await prisma.supplierOrder.deleteMany({
    where: { channel: "PARTNER_PORTAL" },
  });
  await prisma.supplierOrder.createMany({
    data: partnerOrders.map((order) => ({
      ...order,
      channel: "PARTNER_PORTAL" as const,
    })),
  });

  console.log(`Created ${partnerOrders.length} partner portal supplier orders`);
  console.log(`Partner API signing key ready at ${ensurePartnerSigningKey()}`);

  // Last: the boot guard reads this row as proof the seed ran to completion, so
  // a seed that dies halfway must not leave it behind.
  const existingProjectInit = await prisma.projectInit.findFirst();
  if (!existingProjectInit) {
    await prisma.projectInit.create({
      data: {},
    });
    console.log("Created project initialization timestamp");
  } else {
    console.log("Project initialization already exists, skipping");
  }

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
