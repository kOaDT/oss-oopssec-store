const findFlag = jest.fn();
const findFoundFlag = jest.fn();
const createFoundFlag = jest.fn();

jest.mock("../../lib/prisma", () => ({
  prisma: {
    flag: { findUnique: (...args: unknown[]) => findFlag(...args) },
    foundFlag: {
      findUnique: (...args: unknown[]) => findFoundFlag(...args),
      create: (...args: unknown[]) => createFoundFlag(...args),
    },
  },
}));

jest.mock("../../lib/logger", () => ({
  logger: { error: jest.fn(), warn: jest.fn(), info: jest.fn() },
}));

import { POST } from "../../app/api/flags/verify/route";
import { TUTORIAL_FLAG } from "../../lib/config";
import { getFlag } from "../../lib/flags";
import { logger } from "../../lib/logger";

const INSTALL_KEY = "000102030405060708090a0b0c0d0e0f";
const ROW = { id: "flag-1", slug: "path-traversal" };
const FOUND_AT = new Date("2026-11-22T01:20:00.000Z");

const submit = (flag: string) =>
  POST(
    new Request("http://localhost/api/flags/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ flag }),
    })
  );

// The generated client cannot load under Jest, so this mirrors the shape of
// its PrismaClientKnownRequestError: the code is what the route can rely on.
const uniqueViolation = () =>
  Object.assign(
    new Error("Unique constraint failed on the fields: (`flagId`)"),
    { code: "P2002" }
  );

const originalKey = process.env.CTF_KEY;

beforeAll(() => {
  process.env.CTF_KEY = INSTALL_KEY;
});

afterAll(() => {
  if (originalKey !== undefined) process.env.CTF_KEY = originalKey;
  else delete process.env.CTF_KEY;
});

beforeEach(() => {
  jest.resetAllMocks();
  findFlag.mockResolvedValue(ROW);
});

describe("POST /api/flags/verify", () => {
  it("records the flag this install derives and names its challenge", async () => {
    findFoundFlag.mockResolvedValueOnce(null);
    createFoundFlag.mockResolvedValueOnce({
      id: "found-1",
      flagId: ROW.id,
      foundAt: FOUND_AT,
    });

    const response = await submit(getFlag(ROW.slug));

    expect(await response.json()).toEqual({
      valid: true,
      slug: ROW.slug,
      alreadyFound: false,
      foundAt: FOUND_AT.toISOString(),
    });
    expect(createFoundFlag).toHaveBeenCalledWith({ data: { flagId: ROW.id } });
  });

  it("reports a flag captured before as already found", async () => {
    findFoundFlag.mockResolvedValueOnce({
      id: "found-1",
      flagId: ROW.id,
      foundAt: FOUND_AT,
    });

    const response = await submit(getFlag(ROW.slug));

    expect(await response.json()).toEqual({
      valid: true,
      slug: ROW.slug,
      alreadyFound: true,
      foundAt: FOUND_AT.toISOString(),
    });
  });

  it.each([
    [
      "legacy",
      "a static flag of earlier versions",
      "OSS{p4th_tr4v3rs4l_4tt4ck}",
    ],
    // Derived with openssl from the key ffeeddccbbaa99887766554433221100.
    [
      "foreign",
      "a flag another install derived",
      "OSS{p4th_tr4v3rs4l_4tt4ck_777d7c27a776}",
    ],
    [
      "masked",
      "a masked flag copied from a walkthrough",
      "OSS{p4th_tr4v3rs4l_4tt4ck_••••••••••••}",
    ],
  ])(
    "rejects with reason %s %s, recording nothing",
    async (reason, _case, submission) => {
      const response = await submit(submission);

      expect(await response.json()).toEqual({ valid: false, reason });
      expect(createFoundFlag).not.toHaveBeenCalled();
    }
  );

  it("rejects an unknown flag without a reason", async () => {
    const response = await submit("OSS{not_a_real_flag}");

    expect(await response.json()).toEqual({ valid: false });
  });

  it("accepts the onboarding practice flag without recording it", async () => {
    const response = await submit(TUTORIAL_FLAG);

    expect(await response.json()).toEqual({ valid: true, tutorial: true });
    expect(createFoundFlag).not.toHaveBeenCalled();
  });

  it("answers 500 and asks for an upgrade when the challenge has no row, rather than calling a valid flag invalid", async () => {
    findFlag.mockResolvedValueOnce(null);

    const response = await submit(getFlag(ROW.slug));

    expect(response.status).toBe(500);
    expect(logger.error).toHaveBeenCalledWith(
      expect.objectContaining({
        err: expect.objectContaining({
          message: expect.stringContaining("npm run db:upgrade"),
        }),
      }),
      "Error verifying flag"
    );
  });
});

/**
 * Two submissions of the same correct flag can both pass the "already found?"
 * lookup before either inserts. The unique index on `found_flags.flagId` then
 * rejects the second insert, and that request must still read as a correct
 * flag: the checker shows "Invalid flag" for any `valid: false`.
 */
describe("POST /api/flags/verify with concurrent submissions", () => {
  it("reports the flag as already found when another request recorded it first", async () => {
    findFoundFlag.mockResolvedValueOnce(null).mockResolvedValueOnce({
      id: "found-1",
      flagId: ROW.id,
      foundAt: FOUND_AT,
    });
    createFoundFlag.mockRejectedValueOnce(uniqueViolation());

    const response = await submit(getFlag(ROW.slug));

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      valid: true,
      slug: ROW.slug,
      alreadyFound: true,
      foundAt: FOUND_AT.toISOString(),
    });
  });

  it("still answers 500 for any other database error", async () => {
    findFoundFlag.mockResolvedValueOnce(null);
    createFoundFlag.mockRejectedValueOnce(new Error("database is locked"));

    const response = await submit(getFlag(ROW.slug));

    expect(response.status).toBe(500);
  });
});
