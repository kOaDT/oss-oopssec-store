import type { Address, PrismaClient } from "../../lib/generated/prisma/client";

type AddressSeed = Address;

const addresses = {
  alice: {
    id: "addr-alice-001",
    street: "Al-Buhtori St. 58",
    city: "Amman",
    state: "Amman Governorate",
    zipCode: "11118",
    country: "Jordan",
  },
  bob: {
    id: "addr-bob-001",
    street: "Friedrichstraße 123",
    city: "Berlin",
    state: "Berlin",
    zipCode: "10117",
    country: "Germany",
  },
  visBruta: {
    id: "addr-vis-bruta-001",
    street: "Via Forza Bruta 42",
    city: "Rome",
    state: "Lazio",
    zipCode: "00100",
    country: "Italy",
  },
  default: {
    id: "addr-default-001",
    street: "123 Main Street",
    city: "New York",
    state: "NY",
    zipCode: "10001",
    country: "USA",
  },
} satisfies Record<string, AddressSeed>;

export async function seedAddresses(prisma: PrismaClient) {
  const seedAddress = (address: AddressSeed) =>
    prisma.address.upsert({
      where: { id: address.id },
      update: {},
      create: address,
    });

  const aliceAddress = await seedAddress(addresses.alice);
  const bobAddress = await seedAddress(addresses.bob);
  const visBrutaAddress = await seedAddress(addresses.visBruta);
  await seedAddress(addresses.default);

  return { aliceAddress, bobAddress, visBrutaAddress };
}
