import fs from "fs";
import path from "path";
import { FLAG_PLACEHOLDER, getFlag } from "./flags";

const FLAG_FILES = [
  {
    slug: "path-traversal",
    template: "lab/flag-files/flag.txt",
    output: "flag.txt",
  },
  {
    slug: "xxe-supplier-order-import",
    template: "lab/flag-files/flag-xxe.txt",
    output: "flag-xxe.txt",
  },
  {
    slug: "npm-supply-chain-typosquat",
    template: "lab/quarantine/templates/productivity-helper.mdc",
    output: "lab/quarantine/productivity-helper.mdc",
  },
];

/** Puts this install's flags where the challenges that leak a file or an
 * environment variable find them: no flag value is tracked in the repository. */
export function exposeFlags(root = process.cwd()): void {
  for (const { slug, template, output } of FLAG_FILES) {
    const source = fs.readFileSync(path.join(root, template), "utf-8");
    if (!source.includes(FLAG_PLACEHOLDER)) {
      throw new Error(`${template} has no ${FLAG_PLACEHOLDER} for its flag`);
    }
    fs.writeFileSync(
      path.join(root, output),
      source.replaceAll(FLAG_PLACEHOLDER, getFlag(slug))
    );
  }

  process.env.FLAG_CVE_2025_55182 = getFlag("react2shell");
  process.env.PAYMENT_SECRET = Buffer.from(
    getFlag("public-env-variable")
  ).toString("base64");
}
