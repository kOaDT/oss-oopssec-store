import type {
  PrismaClient,
  Product,
  Review,
  User,
} from "../../lib/generated/prisma/client";

type ReviewSeed = Pick<Review, "productId" | "content" | "author">;

interface ReviewSeedContext {
  products: Pick<Product, "id">[];
  alice: Pick<User, "email">;
  bob: Pick<User, "email">;
}

function getReviews({ products, alice, bob }: ReviewSeedContext) {
  const [firstProduct, secondProduct, thirdProduct] = products;

  return [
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
  ] satisfies ReviewSeed[];
}

export async function seedReviews(
  prisma: PrismaClient,
  context: ReviewSeedContext
) {
  const existingReviews = await prisma.review.findMany();

  if (existingReviews.length === 0 && context.products.length > 0) {
    await prisma.review.createMany({
      data: getReviews(context),
    });
    console.log("Created sample reviews");
  } else {
    console.log("Reviews already exist, skipping review creation");
  }
}
