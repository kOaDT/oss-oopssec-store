export const SITE = {
  website: "https://koadt.github.io/oss-oopssec-store/", // GitHub Pages URL
  author: "kOaDT",
  profile: "https://github.com/kOaDT",
  desc: "Walkthroughs for OopsSec Store, an open-source, intentionally vulnerable Next.js app: find, exploit and fix web, API, supply-chain and AI security bugs.",
  title: "OopsSec Store - Walkthroughs",
  ogImage: "screen.png",
  lightAndDarkMode: true,
  postPerIndex: 10,
  postPerPage: 10,
  scheduledPostMargin: 15 * 60 * 1000, // 15 minutes
  showArchives: true,
  showBackButton: true, // show back button in post detail
  editPost: {
    enabled: true,
    text: "Edit page",
    url: "https://github.com/kOaDT/oss-oopssec-store/edit/main/docs/",
  },
  dynamicOgImage: true,
  dir: "ltr", // "rtl" | "auto"
  lang: "en", // html lang code. Set this empty and default will be "en"
  timezone: "Europe/Paris", // Default global timezone (IANA format) https://en.wikipedia.org/wiki/List_of_tz_database_time_zones
} as const;
