import { readFileSync } from "fs";
import path from "path";
import { seedCanaries, seedChallengeData } from "../../prisma/challenge-data";
import { flags, flagHints } from "../../prisma/flags";
import { CANARY_SLUGS } from "../../lib/sql-injection-canary";
import { parseSchema } from "../../lib/prisma-schema";
import { FLAG_PLACEHOLDER } from "../../lib/flags";
import type { PrismaClient } from "../../lib/generated/prisma/client";

interface CanaryRow {
  slug: string;
  token: string;
}

/**
 * Stands in for the `internal_secrets` table so the upsert can be observed as
 * the rows it leaves behind, which is what an upgrade has to get right.
 */
const fakeDatabase = (rows: CanaryRow[]) => {
  let state = [...rows];

  const client = {
    internalSecret: {
      deleteMany: async ({
        where,
      }: {
        where: { slug: { notIn: string[] } };
      }) => {
        state = state.filter((row) => where.slug.notIn.includes(row.slug));
      },
      upsert: async ({
        where,
        update,
        create,
      }: {
        where: { slug: string };
        update: Partial<CanaryRow>;
        create: CanaryRow;
      }) => {
        const existing = state.find((row) => row.slug === where.slug);
        // `update` has to be applied, or a token rotation would go unnoticed.
        if (existing) Object.assign(existing, update);
        else state.push(create);
      },
    },
  };

  return {
    client: client as unknown as PrismaClient,
    rows: () => state,
  };
};

describe("seedCanaries", () => {
  const [firstSlug] = CANARY_SLUGS;

  let log: jest.SpyInstance;

  beforeAll(() => {
    log = jest.spyOn(console, "log").mockImplementation(() => {});
  });

  afterAll(() => {
    log.mockRestore();
  });

  it("keeps the token of a canary already planted", async () => {
    const db = fakeDatabase([{ slug: firstSlug, token: "CANARY-KEEP-ME" }]);

    await seedCanaries(db.client);

    expect(db.rows()).toContainEqual({
      slug: firstSlug,
      token: "CANARY-KEEP-ME",
    });
  });

  it("plants every canary an upgraded database is missing", async () => {
    const db = fakeDatabase([{ slug: firstSlug, token: "CANARY-KEEP-ME" }]);

    await seedCanaries(db.client);

    expect(
      db
        .rows()
        .map((row) => row.slug)
        .sort()
    ).toEqual([...CANARY_SLUGS].sort());
  });

  it("drops a canary whose challenge no longer exists", async () => {
    const db = fakeDatabase([
      { slug: "retired-injection", token: "CANARY-OLD" },
    ]);

    await seedCanaries(db.client);

    expect(db.rows().map((row) => row.slug)).not.toContain("retired-injection");
  });
});

interface FlagRow {
  id: string;
  slug: string;
  markdownFile?: string;
  cve?: string | null;
  cwe?: string | null;
  owasp?: string | null;
}

interface SupplierOrderRow {
  id: string;
  channel: "XML_IMPORT" | "PARTNER_PORTAL";
  notes: string | null;
}

interface WishlistRow {
  id: string;
  note: string | null;
}

interface HintRow {
  id: string;
  flagId: string;
  level: number;
  content: string;
}

// Prisma throws on a field the table does not have; the fake has to as well,
// or a curriculum-only field leaking into the upsert would pass here and break
// every real seed.
const flagsTable = parseSchema(
  readFileSync(
    path.join(__dirname, "..", "..", "prisma", "schema.prisma"),
    "utf-8"
  )
).find((table) => table.table === "flags");
if (!flagsTable)
  throw new Error("prisma/schema.prisma declares no flags table");
const FLAG_COLUMNS = flagsTable.columns;
const rejectUnknownColumns = (data: object) => {
  const unknown = Object.keys(data).filter(
    (key) => !FLAG_COLUMNS.includes(key)
  );
  if (unknown.length > 0) {
    throw new Error(`Unknown argument ${unknown.join(", ")}`);
  }
};

/**
 * Stands in for `flags` and `hints`, the two tables `found_flags` and
 * `revealed_hints` point at: an upgrade that recreated either row instead of
 * updating it would drop the progress hanging off the old id.
 */
const fakeChallengeDatabase = (
  flagRows: FlagRow[],
  hintRows: HintRow[],
  supplierOrderRows: SupplierOrderRow[] = [],
  wishlistRows: WishlistRow[] = []
) => {
  let minted = 0;

  const client = {
    flag: {
      upsert: async ({
        where,
        update,
        create,
      }: {
        where: { slug: string };
        update: Partial<FlagRow>;
        create: Omit<FlagRow, "id">;
      }) => {
        rejectUnknownColumns(update);
        rejectUnknownColumns(create);
        const existing = flagRows.find((row) => row.slug === where.slug);
        if (existing) Object.assign(existing, update);
        else flagRows.push({ id: `minted-${++minted}`, ...create });
      },
      findUnique: async ({ where }: { where: { slug: string } }) =>
        flagRows.find((row) => row.slug === where.slug) ?? null,
      deleteMany: async ({
        where,
      }: {
        where: { slug: { notIn: string[] } };
      }) => {
        const kept = flagRows.filter((row) =>
          where.slug.notIn.includes(row.slug)
        );
        const count = flagRows.length - kept.length;
        flagRows.splice(0, flagRows.length, ...kept);
        return { count };
      },
    },
    hint: {
      upsert: async ({
        where,
        update,
        create,
      }: {
        where: { flagId_level: { flagId: string; level: number } };
        update: Partial<HintRow>;
        create: Omit<HintRow, "id">;
      }) => {
        const { flagId, level } = where.flagId_level;
        const existing = hintRows.find(
          (row) => row.flagId === flagId && row.level === level
        );
        if (existing) Object.assign(existing, update);
        else hintRows.push({ id: `minted-${++minted}`, ...create });
      },
    },
    internalSecret: {
      deleteMany: async () => {},
      upsert: async () => {},
    },
    revokedHubToken: {
      deleteMany: async () => ({ count: 0 }),
    },
    supplierOrder: {
      deleteMany: async ({
        where,
      }: {
        where: { channel: SupplierOrderRow["channel"] };
      }) => {
        const kept = supplierOrderRows.filter(
          (row) => row.channel !== where.channel
        );
        supplierOrderRows.splice(0, supplierOrderRows.length, ...kept);
      },
      createMany: async ({ data }: { data: SupplierOrderRow[] }) => {
        supplierOrderRows.push(...data);
      },
    },
    wishlist: {
      updateMany: async ({
        where,
        data,
      }: {
        where: { id: string };
        data: Partial<WishlistRow>;
      }) => {
        const matched = wishlistRows.filter((row) => row.id === where.id);
        matched.forEach((row) => Object.assign(row, data));
        return { count: matched.length };
      },
    },
  };

  return client as unknown as PrismaClient;
};

describe("seedChallengeData", () => {
  const [firstFlag] = flags;

  let log: jest.SpyInstance;

  beforeAll(() => {
    log = jest.spyOn(console, "log").mockImplementation(() => {});
  });

  afterAll(() => {
    log.mockRestore();
  });

  it("creates every challenge of a fresh install with columns the flags table has", async () => {
    const flagRows: FlagRow[] = [];

    await seedChallengeData(fakeChallengeDatabase(flagRows, []));

    expect(flagRows.map((row) => row.slug).sort()).toEqual(
      flags.map((flag) => flag.slug).sort()
    );
  });

  it("refreshes a flag a player already captured without changing its id", async () => {
    const flagRows: FlagRow[] = [
      { id: "captured", slug: firstFlag.slug, markdownFile: "stale.md" },
    ];

    await seedChallengeData(fakeChallengeDatabase(flagRows, []));

    expect(flagRows).toContainEqual(
      expect.objectContaining({
        id: "captured",
        markdownFile: firstFlag.markdownFile,
      })
    );
  });

  it("clears a badge the curriculum entry no longer carries", async () => {
    const unbadged = flags.find((flag) => !flag.cve);
    if (!unbadged) throw new Error("expected a flag declared without a cve");

    const flagRows: FlagRow[] = [
      {
        id: "captured",
        slug: unbadged.slug,
        cve: "CVE-2000-0000",
      },
    ];

    await seedChallengeData(fakeChallengeDatabase(flagRows, []));

    expect(flagRows).toContainEqual(
      expect.objectContaining({ id: "captured", cve: null })
    );
  });

  it("drops a flag that left the curriculum, so progress stops counting it", async () => {
    const flagRows: FlagRow[] = [{ id: "retired", slug: "retired-challenge" }];

    await seedChallengeData(fakeChallengeDatabase(flagRows, []));

    expect(flagRows.map((row) => row.slug)).not.toContain("retired-challenge");
  });

  it("refreshes a hint a player already revealed without changing its id", async () => {
    const flagRows: FlagRow[] = [{ id: "captured", slug: firstFlag.slug }];
    const hintRows: HintRow[] = [
      { id: "revealed", flagId: "captured", level: 1, content: "stale hint" },
    ];

    await seedChallengeData(fakeChallengeDatabase(flagRows, hintRows));

    expect(
      hintRows.filter((row) => row.flagId === "captured" && row.level === 1)
    ).toEqual([
      {
        id: "revealed",
        flagId: "captured",
        level: 1,
        content: flagHints[firstFlag.slug][0],
      },
    ]);
  });

  it("swaps the static flag an older install holds in a partner order note for the placeholder", async () => {
    const supplierOrders: SupplierOrderRow[] = [
      {
        id: "sup-ord-lettuce-002",
        channel: "PARTNER_PORTAL",
        notes: "EDI credentials rotated: OSS{jwt_4lg_c0nfus10n}",
      },
    ];

    await seedChallengeData(fakeChallengeDatabase([], [], supplierOrders));

    const notes = supplierOrders.map((row) => row.notes ?? "").join("\n");
    expect(notes).toContain(FLAG_PLACEHOLDER);
    expect(notes).not.toContain("OSS{");
  });

  it("clears the static flag an older install holds in the admin wishlist note", async () => {
    const bola = flags.find(
      (flag) => flag.slug === "broken-object-level-authorization"
    );
    if (!bola) throw new Error("expected the BOLA challenge in the curriculum");
    const wishlists: WishlistRow[] = [
      { id: "wl-internal-001", note: `OSS{${bola.tag}}` },
    ];

    await seedChallengeData(fakeChallengeDatabase([], [], [], wishlists));

    expect(wishlists).toEqual([{ id: "wl-internal-001", note: null }]);
  });

  it("keeps the supplier orders a player imported", async () => {
    const imported: SupplierOrderRow = {
      id: "imported",
      channel: "XML_IMPORT",
      notes: "Player payload",
    };
    const supplierOrders = [imported];

    await seedChallengeData(fakeChallengeDatabase([], [], supplierOrders));

    expect(supplierOrders).toContainEqual(imported);
  });
});
