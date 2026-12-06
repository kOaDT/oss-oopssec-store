import crypto from "crypto";
import type {
  Address,
  PrismaClient,
  User,
} from "../../lib/generated/prisma/client";

type UserSeed = Pick<User, "email" | "password" | "role"> &
  Partial<Pick<User, "displayName" | "bio">>;

interface UserSeedAddresses {
  aliceAddress: Pick<Address, "id">;
  bobAddress: Pick<Address, "id">;
  visBrutaAddress: Pick<Address, "id">;
}

const users = {
  alice: {
    email: "alice@example.com",
    password: "iloveduck",
    role: "CUSTOMER",
    displayName: "Alice",
    bio: "I love ducks and online shopping!",
  },
  bob: {
    email: "bob@example.com",
    password: "qwerty",
    role: "CUSTOMER",
    displayName: "Bob",
    bio: "Regular customer, security enthusiast.",
  },
  visBruta: {
    email: "vis.bruta@example.com",
    password: "sunshine",
    role: "CUSTOMER",
  },
  admin: {
    email: "admin@oss.com",
    password: "admin",
    role: "ADMIN",
  },
} satisfies Record<string, UserSeed>;

export async function seedUsers(
  prisma: PrismaClient,
  { aliceAddress, bobAddress, visBrutaAddress }: UserSeedAddresses
) {
  const seedUser = (
    user: UserSeed,
    addressId?: string,
    update: Partial<Pick<User, "creditBalance">> = {}
  ) => {
    const { email, role, ...profile } = user;
    const data = {
      ...profile,
      password: crypto.createHash("md5").update(user.password).digest("hex"),
      ...(addressId ? { addressId } : {}),
    };

    return prisma.user.upsert({
      where: { email },
      update: { ...data, ...update },
      create: { ...data, email, role },
    });
  };

  const alice = await seedUser(users.alice, aliceAddress.id, {
    creditBalance: 0,
  });
  const bob = await seedUser(users.bob, bobAddress.id);
  const visBruta = await seedUser(users.visBruta, visBrutaAddress.id);
  const admin = await seedUser(users.admin);

  console.log("Created users:", {
    alice: alice.email,
    admin: admin.email,
    bob: bob.email,
    visBruta: visBruta.email,
  });

  return { alice, bob, visBruta, admin };
}
