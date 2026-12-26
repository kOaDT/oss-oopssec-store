import crypto from "crypto";
import { flags } from "../prisma/flags";
import { getCtfKey } from "./ctf-key";

const SUFFIX_LENGTH = 12;
const DERIVED_FLAG = new RegExp(
  `^OSS\\{([a-z0-9_]+)_([0-9a-f]{${SUFFIX_LENGTH}})\\}$`
);
// Walkthroughs print every flag with its suffix masked this way.
const MASKED_FLAG = /^OSS\{([a-z0-9_]+)_•+\}$/;

const tagBySlug = new Map(flags.map(({ slug, tag }) => [slug, tag]));
const slugByTag = new Map(flags.map(({ slug, tag }) => [tag, slug]));

const deriveSuffix = (slug: string) =>
  crypto
    .createHmac("sha256", getCtfKey())
    .update(slug)
    .digest("hex")
    .slice(0, SUFFIX_LENGTH);

/** Stands for a flag in seeded text, so the database never holds a value. */
export const FLAG_PLACEHOLDER = "{{flag}}";

export function getFlag(slug: string): string {
  const tag = tagBySlug.get(slug);
  if (!tag) throw new Error(`No challenge has the slug "${slug}"`);
  return `OSS{${tag}_${deriveSuffix(slug)}}`;
}

/**
 * `legacy` is the static flag of earlier versions, `foreign` a flag another
 * install derived, `masked` one copied from a walkthrough. Telling the player
 * any of them leaks nothing: tags are public.
 */
export type FlagMatch =
  | { slug: string }
  | { reason: "legacy" | "foreign" | "masked" }
  | null;

export function matchFlag(input: string): FlagMatch {
  const submitted = input.trim();

  const derived = DERIVED_FLAG.exec(submitted);
  if (derived) {
    const [, tag, suffix] = derived;
    const slug = slugByTag.get(tag);
    if (slug) {
      const expected = Buffer.from(deriveSuffix(slug));
      return crypto.timingSafeEqual(Buffer.from(suffix), expected)
        ? { slug }
        : { reason: "foreign" };
    }
  }

  const maskedTag = MASKED_FLAG.exec(submitted)?.[1];
  if (maskedTag !== undefined && slugByTag.has(maskedTag)) {
    return { reason: "masked" };
  }

  const body = /^OSS\{(.+)\}$/.exec(submitted)?.[1];
  return body !== undefined && slugByTag.has(body)
    ? { reason: "legacy" }
    : null;
}
