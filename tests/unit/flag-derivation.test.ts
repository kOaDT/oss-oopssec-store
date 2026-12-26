import { flags } from "../../prisma/flags";

const INSTALL_KEY = "000102030405060708090a0b0c0d0e0f";

describe("flag derivation", () => {
  const originalKey = process.env.CTF_KEY;

  const loadFlags = async (key: string) => {
    process.env.CTF_KEY = key;
    jest.resetModules();
    return import("../../lib/flags");
  };

  afterEach(() => {
    if (originalKey !== undefined) process.env.CTF_KEY = originalKey;
    else delete process.env.CTF_KEY;
    jest.resetModules();
  });

  describe("getFlag", () => {
    it("appends the first 12 hex characters of HMAC-SHA256(key, slug) to the tag", async () => {
      const { getFlag } = await loadFlags(INSTALL_KEY);

      // Reference computed with `openssl dgst -sha256 -mac HMAC`, not with the
      // code under test.
      expect(getFlag("path-traversal")).toBe(
        "OSS{p4th_tr4v3rs4l_4tt4ck_ee4500893929}"
      );
    });

    it("refuses a slug no challenge has", async () => {
      const { getFlag } = await loadFlags(INSTALL_KEY);

      expect(() => getFlag("no-such-challenge")).toThrow('"no-such-challenge"');
    });
  });

  describe("matchFlag", () => {
    it("recognises the flag of every challenge on this install", async () => {
      const { getFlag, matchFlag } = await loadFlags(INSTALL_KEY);

      for (const { slug } of flags) {
        expect(matchFlag(getFlag(slug))).toEqual({ slug });
      }
    });

    it("ignores the whitespace a copy and paste brings along", async () => {
      const { matchFlag } = await loadFlags(INSTALL_KEY);

      expect(matchFlag("  OSS{p4th_tr4v3rs4l_4tt4ck_ee4500893929}\n")).toEqual({
        slug: "path-traversal",
      });
    });

    it("tells a static flag of earlier versions apart", async () => {
      const { matchFlag } = await loadFlags(INSTALL_KEY);

      expect(matchFlag("OSS{p4th_tr4v3rs4l_4tt4ck}")).toEqual({
        reason: "legacy",
      });
    });

    it("tells a flag derived by another install apart", async () => {
      const { matchFlag } = await loadFlags(INSTALL_KEY);

      // Derived with openssl from the key ffeeddccbbaa99887766554433221100.
      expect(matchFlag("OSS{p4th_tr4v3rs4l_4tt4ck_777d7c27a776}")).toEqual({
        reason: "foreign",
      });
    });

    it("tells a masked flag copied from a walkthrough apart", async () => {
      const { matchFlag } = await loadFlags(INSTALL_KEY);

      expect(matchFlag("OSS{p4th_tr4v3rs4l_4tt4ck_••••••••••••}")).toEqual({
        reason: "masked",
      });
    });

    it.each([
      ["an unknown tag", "OSS{n0t_4_ch4ll3ng3_ee4500893929}"],
      [
        "a masked flag with an unknown tag",
        "OSS{n0t_4_ch4ll3ng3_••••••••••••}",
      ],
      ["an uppercase suffix", "OSS{p4th_tr4v3rs4l_4tt4ck_EE4500893929}"],
      ["a truncated suffix", "OSS{p4th_tr4v3rs4l_4tt4ck_ee45008939}"],
      ["a tag without the OSS{} wrapper", "p4th_tr4v3rs4l_4tt4ck"],
      ["the onboarding practice flag", "OSS{0ops_i_h4ck3d_1t}"],
      ["an empty submission", ""],
    ])("rejects %s", async (_case, submission) => {
      const { matchFlag } = await loadFlags(INSTALL_KEY);

      expect(matchFlag(submission)).toBeNull();
    });
  });
});
