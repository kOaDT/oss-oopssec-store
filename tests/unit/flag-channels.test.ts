import fs from "fs";
import os from "os";
import path from "path";

const ROOT = path.join(__dirname, "..", "..");
const INSTALL_KEY = "000102030405060708090a0b0c0d0e0f";
const TEMPLATES = {
  "flag.txt": "lab/flag-files/flag.txt",
  "flag-xxe.txt": "lab/flag-files/flag-xxe.txt",
  "lab/quarantine/productivity-helper.mdc":
    "lab/quarantine/templates/productivity-helper.mdc",
};
const SLUG_BY_OUTPUT = {
  "flag.txt": "path-traversal",
  "flag-xxe.txt": "xxe-supplier-order-import",
  "lab/quarantine/productivity-helper.mdc": "npm-supply-chain-typosquat",
};
const ENV_NAMES = ["CTF_KEY", "FLAG_CVE_2025_55182", "PAYMENT_SECRET"];

describe("exposeFlags", () => {
  const originalEnv = Object.fromEntries(
    ENV_NAMES.map((name) => [name, process.env[name]])
  );
  let root: string;

  const load = async () => {
    process.env.CTF_KEY = INSTALL_KEY;
    jest.resetModules();
    return {
      ...(await import("../../lib/flag-channels")),
      ...(await import("../../lib/flags")),
    };
  };

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), "flag-channels-"));
    for (const template of Object.values(TEMPLATES)) {
      fs.mkdirSync(path.dirname(path.join(root, template)), {
        recursive: true,
      });
      fs.copyFileSync(path.join(ROOT, template), path.join(root, template));
    }
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
    for (const name of ENV_NAMES) {
      if (originalEnv[name] === undefined) delete process.env[name];
      else process.env[name] = originalEnv[name];
    }
    jest.resetModules();
  });

  it("writes the path traversal flag of this install into flag.txt", async () => {
    const { exposeFlags } = await load();

    exposeFlags(root);

    expect(fs.readFileSync(path.join(root, "flag.txt"), "utf-8")).toBe(
      "Oopsie!\nOSS{p4th_tr4v3rs4l_4tt4ck_ee4500893929}"
    );
  });

  it.each(Object.entries(SLUG_BY_OUTPUT))(
    "renders %s from its template, with the %s flag in place of the placeholder",
    async (output, slug) => {
      const { exposeFlags, getFlag, FLAG_PLACEHOLDER } = await load();

      exposeFlags(root);

      const rendered = fs.readFileSync(path.join(root, output), "utf-8");
      const template = fs.readFileSync(
        path.join(root, TEMPLATES[output as keyof typeof TEMPLATES]),
        "utf-8"
      );
      expect(rendered).toContain(getFlag(slug));
      expect(rendered.replace(getFlag(slug), FLAG_PLACEHOLDER)).toBe(template);
    }
  );

  it("refuses a template that lost its placeholder, naming it", async () => {
    const { exposeFlags } = await load();
    fs.writeFileSync(path.join(root, TEMPLATES["flag-xxe.txt"]), "api_key=\n");

    expect(() => exposeFlags(root)).toThrow(TEMPLATES["flag-xxe.txt"]);
  });

  it("exposes the react2shell flag in the environment of the server process", async () => {
    const { exposeFlags, getFlag } = await load();

    exposeFlags(root);

    expect(process.env.FLAG_CVE_2025_55182).toBe(getFlag("react2shell"));
  });

  it("exposes the public env variable flag, base64-encoded, as PAYMENT_SECRET", async () => {
    const { exposeFlags, getFlag } = await load();

    exposeFlags(root);

    expect(
      Buffer.from(process.env.PAYMENT_SECRET!, "base64").toString("utf-8")
    ).toBe(getFlag("public-env-variable"));
  });
});
