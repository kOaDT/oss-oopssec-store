import type {
  PrismaClient,
  Product,
  User,
  Wishlist,
  WishlistItem,
} from "../../lib/generated/prisma/client";

type WishlistItemSeed = Pick<WishlistItem, "wishlistId" | "productId">;
type WishlistSeed = Pick<Wishlist, "id" | "name" | "isPublic"> & {
  productIndexes: number[];
};

interface WishlistSeedContext {
  products: Pick<Product, "id">[];
  alice: Pick<User, "id">;
  bob: Pick<User, "id">;
  admin: Pick<User, "id">;
}

export const ADMIN_WISHLIST_ID = "wl-internal-001";

const wishlists = {
  alice: {
    id: "wl-alice-001",
    name: "My Favorites",
    isPublic: false,
    productIndexes: [0, 3, 8],
  },
  bob: {
    id: "wl-bob-001",
    name: "Weekend Groceries",
    isPublic: false,
    productIndexes: [1, 5, 7, 11],
  },
  admin: {
    id: ADMIN_WISHLIST_ID,
    name: "Q4 Procurement List",
    isPublic: false,
    productIndexes: [4, 9, 10, 13],
  },
} satisfies Record<string, WishlistSeed>;

export async function seedWishlists(
  prisma: PrismaClient,
  { products, alice, bob, admin }: WishlistSeedContext
) {
  const existingWishlists = await prisma.wishlist.findFirst();

  if (!existingWishlists) {
    const seedWishlist = async (seed: WishlistSeed, userId: User["id"]) => {
      const { productIndexes, ...data } = seed;
      const wishlist = await prisma.wishlist.create({
        data: { ...data, userId },
      });

      const items = productIndexes.map((index) => ({
        wishlistId: wishlist.id,
        productId: products[index].id,
      })) satisfies WishlistItemSeed[];

      await prisma.wishlistItem.createMany({ data: items });
    };

    await seedWishlist(wishlists.alice, alice.id);
    await seedWishlist(wishlists.bob, bob.id);

    await seedWishlist(wishlists.admin, admin.id);

    console.log("Created wishlists for Alice, Bob, and admin");
  } else {
    console.log("Wishlists already exist, skipping wishlist creation");
  }
}
