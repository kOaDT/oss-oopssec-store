import type { Props } from "astro";
import IconMail from "@/assets/icons/IconMail.svg";
import IconGitHub from "@/assets/icons/IconGitHub.svg";
import IconNpm from "@/assets/icons/IconNpm.svg";
import IconDocker from "@/assets/icons/IconDocker.svg";
import IconTryHackMe from "@/assets/icons/IconTryHackMe.svg";
import IconBluesky from "@/assets/icons/IconBluesky.svg";
import IconWhatsapp from "@/assets/icons/IconWhatsapp.svg";
import IconFacebook from "@/assets/icons/IconFacebook.svg";
import IconTelegram from "@/assets/icons/IconTelegram.svg";
import IconPinterest from "@/assets/icons/IconPinterest.svg";
import { SITE } from "@/config";

interface Social {
  name: string;
  href: string;
  linkTitle: string;
  icon: (_props: Props) => Element;
}

export const SOCIALS: Social[] = [
  {
    name: "GitHub",
    href: "https://github.com/kOaDT/oss-oopssec-store",
    linkTitle: `${SITE.title} on GitHub`,
    icon: IconGitHub,
  },
  {
    name: "NPM",
    href: "https://www.npmjs.com/package/create-oss-store",
    linkTitle: `${SITE.title} on NPM`,
    icon: IconNpm,
  },
  {
    name: "Docker Hub",
    href: "https://hub.docker.com/r/leogra/oss-oopssec-store",
    linkTitle: `${SITE.title} on Docker Hub`,
    icon: IconDocker,
  },
  {
    name: "TryHackMe",
    href: "https://tryhackme.com/jr/oopssecstorethesummeraudit",
    linkTitle: `${SITE.title} on TryHackMe`,
    icon: IconTryHackMe,
  },
  {
    name: "Bluesky",
    href: "https://bsky.app/profile/oopssec-store.bsky.social",
    linkTitle: `${SITE.title} on Bluesky`,
    icon: IconBluesky,
  },
  {
    name: "Mail",
    href: "mailto:koadt@proton.me",
    linkTitle: `Send an email to ${SITE.title}`,
    icon: IconMail,
  },
] as const;

export const SHARE_LINKS: Social[] = [
  {
    name: "WhatsApp",
    href: "https://wa.me/?text=",
    linkTitle: `Share this post via WhatsApp`,
    icon: IconWhatsapp,
  },
  {
    name: "Facebook",
    href: "https://www.facebook.com/sharer.php?u=",
    linkTitle: `Share this post on Facebook`,
    icon: IconFacebook,
  },
  {
    name: "Telegram",
    href: "https://t.me/share/url?url=",
    linkTitle: `Share this post via Telegram`,
    icon: IconTelegram,
  },
  {
    name: "Pinterest",
    href: "https://pinterest.com/pin/create/button/?url=",
    linkTitle: `Share this post on Pinterest`,
    icon: IconPinterest,
  },
  {
    name: "Mail",
    href: "mailto:?subject=See%20this%20post&body=",
    linkTitle: `Share this post via email`,
    icon: IconMail,
  },
] as const;

export const HALL_OF_FAME_URL =
  "https://github.com/kOaDT/oss-oopssec-store/blob/main/hall-of-fame/data.json";

const DISCUSSIONS_URL =
  "https://github.com/kOaDT/oss-oopssec-store/discussions";

/**
 * Discussion categories reachable from a walkthrough, with the title prefix
 * each one expects. The slugs are what GitHub derives from the category names:
 * rename a category on the repo and these links silently fall back to the
 * generic picker. The app carries its own copy as `askAboutChallengeUrl` in
 * `lib/discussions.ts` — narrower, since a challenge page only ever links to
 * "stuck" — because the docs site is a separate package and cannot import from
 * it. Both name a thread from `roadmap.ts` so it reads the same whichever entry
 * point opened it.
 */
const DISCUSSION_CATEGORIES = {
  stuck: { slug: "stuck-on-a-challenge", prefix: "[Stuck]" },
  solve: { slug: "show-your-solve", prefix: "[Solve]" },
} as const;

/**
 * Deep link to a new discussion, prefilled for one challenge.
 *
 * `title` is the only field GitHub prefills on a discussion form — the
 * per-field query params that work on issue forms are ignored here. So the
 * challenge name travels in the title, and the form asks for it in a plain
 * input rather than a dropdown that would default to the wrong challenge.
 */
export function challengeDiscussionUrl(
  kind: keyof typeof DISCUSSION_CATEGORIES,
  challenge: { title: string }
): string {
  const { slug, prefix } = DISCUSSION_CATEGORIES[kind];
  const params = new URLSearchParams({
    category: slug,
    title: `${prefix} ${challenge.title}`,
  });
  return `${DISCUSSIONS_URL}/new?${params}`;
}
