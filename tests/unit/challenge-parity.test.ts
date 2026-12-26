import { readdirSync, readFileSync } from "fs";
import { join } from "path";
import { flags, flagHints } from "../../prisma/flags";
import { CANARY_SLUGS } from "../../lib/sql-injection-canary";
import { CURRICULUM, TOTAL_CHALLENGES } from "../../docs/src/data/roadmap";
import {
  COMPARISON,
  LABS,
  LAST_VERIFIED,
  type Cell,
} from "../../docs/src/data/comparison";
import { CATEGORY_LABELS } from "../../lib/format";
import { askAboutChallengeUrl } from "../../lib/discussions";
import { matchFlag } from "../../lib/flags";

/**
 * Adding a challenge means touching a dozen files across the app, the docs site
 * and the marketing copy. Nothing else fails when one of them is forgotten:
 * the app reads its totals from the database, and the docs site only validates
 * `walkthroughSlug`. This suite is the safety net — every failure message names
 * the file left behind.
 *
 * See the "Adding a challenge" checklist in CONTRIBUTING.md.
 */

const ROOT = join(__dirname, "..", "..");
const read = (...segments: string[]) =>
  readFileSync(join(ROOT, ...segments), "utf-8");

const CHALLENGES = CURRICULUM.flatMap((chapter) =>
  chapter.challenges.map((challenge) => ({
    ...challenge,
    chapterTitle: chapter.title,
  }))
);

const DIFFICULTY_EMOJI: Record<string, string> = {
  EASY: "🟢",
  MEDIUM: "🟡",
  HARD: "🔴",
};

/** Renders `estimatedMinutes` the way the EDUCATORS.md catalog spells it. */
function formatEstimate([min, max]: [number, number | null]): string {
  if (max === null) return `${min}+ min`;
  return min === max ? `${min} min` : `${min}–${max} min`;
}

/** Renders a comparison cell the way the README table spells it. */
function markdownCell({ status, detail }: Cell): string {
  if (status === "partial") return detail ? `Partial (${detail})` : "Partial";
  const mark = status === "yes" ? "✅" : status === "no" ? "❌" : "";
  return [mark, detail].filter(Boolean).join(" ");
}

/** Markdown table rows following the header line that starts with `marker`. */
function tableRows(markdown: string, marker: string): string[][] {
  const lines = markdown.split("\n");
  const header = lines.findIndex((line) => line.startsWith(marker));
  expect(header).toBeGreaterThan(-1);

  const rows: string[][] = [];
  for (let i = header + 2; i < lines.length && lines[i].startsWith("|"); i++) {
    rows.push(
      lines[i]
        .split("|")
        .slice(1, -1)
        .map((cell) => cell.trim())
    );
  }
  return rows;
}

interface CountTarget {
  label: string;
  expected: number;
}

interface CountRule {
  pattern: RegExp;
  targets: CountTarget[];
  minMatches?: number;
}

/** 1-based line number of character offset `index` within `text`. */
function lineAt(text: string, index: number): number {
  return text.slice(0, index).split("\n").length;
}

/**
 * Checks every match of each `CountRule` in `content` and returns formatted
 * `<file>:<line>: ...` messages for missing patterns or mismatched counts.
 */
function findCountMismatches(
  file: string,
  content: string,
  rules: CountRule[]
): string[] {
  const mismatches: string[] = [];

  for (const { pattern, targets, minMatches = 1 } of rules) {
    const regexFlags = pattern.flags.includes("g")
      ? pattern.flags
      : `${pattern.flags}g`;
    const globalPattern = new RegExp(pattern.source, regexFlags);
    const matches = [...content.matchAll(globalPattern)];

    if (matches.length < minMatches) {
      mismatches.push(
        `${file}: expected >= ${minMatches} match(es) for /${pattern.source}/, found ${matches.length}`
      );
    }

    for (const match of matches) {
      const line = lineAt(content, match.index);
      targets.forEach(({ label, expected }, index) => {
        const found = Number(match[index + 1]);
        if (found !== expected) {
          mismatches.push(
            `${file}:${line}: expected ${expected} ${label}, found ${found}`
          );
        }
      });
    }
  }

  return mismatches;
}

// Matches the static flag of earlier versions and any install's derived one.
const FLAG_PREFIXES = flags.map((f) => `OSS{${f.tag}`);

describe("prisma/flags.ts", () => {
  it("gives every challenge a unique tag of lowercase letters, digits and underscores, and a kebab-case slug", () => {
    for (const { tag, slug } of flags) {
      expect([slug, tag]).toEqual([
        slug,
        expect.stringMatching(/^[a-z0-9_]+$/),
      ]);
      expect(slug).toMatch(/^[a-z0-9]+(-[a-z0-9]+)*$/);
    }

    expect(new Set(flags.map((f) => f.tag)).size).toBe(flags.length);
    expect(new Set(flags.map((f) => f.slug)).size).toBe(flags.length);
  });

  it("only uses categories declared in the Prisma schema", () => {
    const schema = read("prisma", "schema.prisma");
    const block = schema.match(/enum FlagCategory \{([^}]*)\}/);
    expect(block).not.toBeNull();

    const declared = block![1].trim().split(/\s+/);
    for (const { slug, category } of flags) {
      expect([slug, declared.includes(category)]).toEqual([slug, true]);
    }

    // A new category needs a human-readable label, or the UI renders nothing.
    expect(Object.keys(CATEGORY_LABELS).sort()).toEqual([...declared].sort());
  });

  it("tags CVE, CWE and OWASP identifiers in a linkable format", () => {
    for (const { slug, cve, cwe, owasp } of flags) {
      if (cve)
        expect([slug, cve]).toEqual([
          slug,
          expect.stringMatching(/^CVE-\d{4}-\d{4,}$/),
        ]);
      if (cwe)
        expect([slug, cwe]).toEqual([slug, expect.stringMatching(/^CWE-\d+$/)]);
      if (owasp)
        expect([slug, owasp]).toEqual([
          slug,
          expect.stringMatching(/^A\d{2}:(2021|2025)$/),
        ]);
    }
  });
});

describe("lib/sql-injection-canary.ts", () => {
  it("names a flag for every canary the seed plants", () => {
    const slugs = flags.map((flag) => flag.slug);
    for (const slug of CANARY_SLUGS) {
      expect([slug, slugs.includes(slug)]).toEqual([slug, true]);
    }
  });
});

describe("content/vulnerabilities", () => {
  const files = readdirSync(join(ROOT, "content", "vulnerabilities")).filter(
    (file) => file.endsWith(".md")
  );

  it("has the reference doc every flag points at, and no orphan file", () => {
    const referenced = flags.map((f) => f.markdownFile);

    for (const { slug, markdownFile } of flags) {
      expect([slug, files.includes(markdownFile)]).toEqual([slug, true]);
    }

    const orphans = files.filter((file) => !referenced.includes(file));
    expect(orphans).toEqual([]);
  });

  it("never spoils a flag value (those belong in the walkthrough)", () => {
    for (const file of files) {
      const content = read("content", "vulnerabilities", file);
      const leaked = FLAG_PREFIXES.filter((prefix) => content.includes(prefix));
      expect([file, leaked]).toEqual([file, []]);
    }
  });
});

describe("docs/src/data/blog", () => {
  const originalKey = process.env.CTF_KEY;

  // A flag with a real suffix needs a key to be told apart: a fixed one keeps
  // the suite from creating a key file next to the database.
  beforeAll(() => {
    process.env.CTF_KEY = "000102030405060708090a0b0c0d0e0f";
  });

  afterAll(() => {
    if (originalKey !== undefined) process.env.CTF_KEY = originalKey;
    else delete process.env.CTF_KEY;
  });

  it("shows every flag masked, as the flag checker recognises a copied one", () => {
    const posts = readdirSync(join(ROOT, "docs", "src", "data", "blog")).filter(
      (file) => file.endsWith(".md")
    );

    for (const file of posts) {
      const content = read("docs", "src", "data", "blog", file);
      // Commands and payloads that merely mention the prefix are not flags.
      for (const [shown] of content.matchAll(/OSS\{[a-z0-9_][^}\s]*\}/g)) {
        expect([file, shown, matchFlag(shown)]).toEqual([
          file,
          shown,
          { reason: "masked" },
        ]);
      }
    }
  });
});

describe("hints", () => {
  it("gives every flag exactly three non-empty progressive hints", () => {
    for (const { slug } of flags) {
      const hints = flagHints[slug];
      expect([slug, hints?.length]).toEqual([slug, 3]);
      for (const hint of hints) {
        expect([slug, hint.trim().length > 0]).toEqual([slug, true]);
      }
    }
  });

  it("never spoils a flag value (level 3 is near-solution, not the answer)", () => {
    for (const [slug, hints] of Object.entries(flagHints)) {
      hints.forEach((hint, index) => {
        const leaked = FLAG_PREFIXES.filter((prefix) => hint.includes(prefix));
        expect([slug, index + 1, leaked]).toEqual([slug, index + 1, []]);
      });
    }
  });

  it("has no hints keyed on an unknown slug", () => {
    const slugs = flags.map((f) => f.slug);
    const unknown = Object.keys(flagHints).filter(
      (slug) => !slugs.includes(slug)
    );
    expect(unknown).toEqual([]);
  });
});

describe("docs/src/data/roadmap.ts", () => {
  it("covers every flag exactly once", () => {
    expect(TOTAL_CHALLENGES).toBe(flags.length);
    expect(CHALLENGES.map((c) => c.slug).sort()).toEqual(
      flags.map((f) => f.slug).sort()
    );
  });

  it("agrees with the seed on difficulty, category and walkthrough", () => {
    for (const challenge of CHALLENGES) {
      const flag = flags.find((f) => f.slug === challenge.slug);
      expect([challenge.slug, flag]).not.toEqual([challenge.slug, undefined]);
      expect([challenge.slug, challenge.difficulty]).toEqual([
        challenge.slug,
        flag!.difficulty,
      ]);
      expect([challenge.slug, challenge.category]).toEqual([
        challenge.slug,
        flag!.category,
      ]);
      expect([challenge.slug, challenge.walkthroughSlug]).toEqual([
        challenge.slug,
        flag!.walkthroughSlug,
      ]);
    }
  });

  it("points every walkthroughSlug at an existing post", () => {
    /* Astro's glob loader ids a post by its frontmatter `slug` when present,
     * and by its file name otherwise. `walkthroughSlug` matches that id, not
     * necessarily the file on disk. */
    const posts = readdirSync(join(ROOT, "docs", "src", "data", "blog"))
      .filter((file) => file.endsWith(".md"))
      .map((file) => {
        const frontmatter = read("docs", "src", "data", "blog", file);
        const override = frontmatter.match(/^slug: (.+)$/m);
        return override ? override[1].trim() : file.replace(/\.md$/, "");
      });

    for (const { slug, walkthroughSlug } of CHALLENGES) {
      expect([slug, posts.includes(walkthroughSlug)]).toEqual([slug, true]);
    }
  });

  it("only lists prerequisites that exist and come earlier", () => {
    CHALLENGES.forEach((challenge, index) => {
      for (const prerequisite of challenge.prerequisites ?? []) {
        expect([challenge.slug, prerequisite]).toEqual([
          challenge.slug,
          expect.any(Number),
        ]);
        expect(prerequisite).toBeGreaterThan(0);
        expect(prerequisite).toBeLessThan(index + 1);
      }
    });
  });

  it("stays free of imports so the Docker image can ship it alone", () => {
    /* `lib/discussions.ts` imports this file, and the Dockerfile copies it as
     * the single exception to excluding `docs/`. An import added here
     * would resolve everywhere except inside the image, where it fails at
     * `next build` — a break invisible to every check that runs before it. */
    const source = read("docs", "src", "data", "roadmap.ts");
    const imports = source.match(/^\s*import\s.+$/gm) ?? [];
    expect(["docs/src/data/roadmap.ts must not import", imports]).toEqual([
      "docs/src/data/roadmap.ts must not import",
      [],
    ]);
  });
});

describe("discussion categories", () => {
  /* GitHub derives a category's slug from its name, attaches the form named
   * after that slug, and silently ignores a `?category=` that resolves to
   * nothing — the link still opens, on the generic picker, with none of the
   * prefill. Four files hardcode these slugs and nothing else compares them, so
   * renaming a category on the repo breaks every entry point at once and no
   * check anywhere goes red. This suite cannot see the repo's category names,
   * but it can hold the four copies to the set of forms that exist. */
  const forms = readdirSync(join(ROOT, ".github", "DISCUSSION_TEMPLATE"))
    .filter((file) => file.endsWith(".yml"))
    .map((file) => file.replace(/\.yml$/, ""));

  /** The `?category=` slug of every discussion deep link in a file. */
  const linkedFrom = (...segments: string[]) =>
    [
      ...read(...segments).matchAll(/discussions\/new\?category=([a-z0-9-]+)/g),
    ].map((match) => match[1]);

  /** `{ slug, prefix }` of `DISCUSSION_CATEGORIES`, scoped to that object so a
   * later constant carrying its own `slug:` is not read as a category. */
  const docsCategories = () => {
    const block = read("docs", "src", "constants.ts").match(
      /^const DISCUSSION_CATEGORIES = \{$[\s\S]*?^\} as const;$/m
    );
    expect(["docs/src/constants.ts", block !== null]).toEqual([
      "docs/src/constants.ts",
      true,
    ]);
    return [
      ...block![0].matchAll(/slug: "([a-z0-9-]+)", prefix: "([^"]+)"/g),
    ].map(([, slug, prefix]) => ({ slug, prefix }));
  };

  const DEEP_LINKING: Record<string, string[]> = {
    ".github/ISSUE_TEMPLATE/config.yml": [
      ".github",
      "ISSUE_TEMPLATE",
      "config.yml",
    ],
    "README.md": ["README.md"],
  };

  it.each(Object.keys(DEEP_LINKING))(
    "only deep-links categories that have a form, in %s",
    (label) => {
      const linked = linkedFrom(...DEEP_LINKING[label]);
      expect([label, linked.length > 0]).toEqual([label, true]);
      expect([label, linked.filter((slug) => !forms.includes(slug))]).toEqual([
        label,
        [],
      ]);
    }
  );

  it("gives every form a way in from the issue picker", () => {
    /* The forms are only discoverable through these links: a category nobody
     * routes to collects nothing, however good its form is. */
    const linked = linkedFrom(".github", "ISSUE_TEMPLATE", "config.yml");
    expect(forms.filter((slug) => !linked.includes(slug))).toEqual([]);
  });

  it("points the docs site at categories that have a form", () => {
    const slugs = docsCategories().map(({ slug }) => slug);
    expect(slugs.length).toBeGreaterThan(0);
    expect(slugs.filter((slug) => !forms.includes(slug))).toEqual([]);
  });

  it("points the in-lab link at a category that has a form", () => {
    const { searchParams } = new URL(askAboutChallengeUrl(CHALLENGES[0].slug));
    expect(forms).toContain(searchParams.get("category"));
  });

  it("names the challenge in the title, the only field GitHub prefills", () => {
    /* Per-field prefill works on issue forms and is ignored on discussion
     * forms — a `challenge=` param left the dropdown on its first option, which
     * tagged threads with the wrong challenge. The title is what carries it
     * now, so a link that drops the challenge name carries nothing at all. */
    for (const { slug, title } of CHALLENGES) {
      const params = new URL(askAboutChallengeUrl(slug)).searchParams;
      expect([slug, params.get("title")]).toEqual([slug, `[Stuck] ${title}`]);
      expect([slug, [...params.keys()].sort()]).toEqual([
        slug,
        ["category", "title"],
      ]);
    }
  });

  it("prefixes thread titles the way the forms themselves do", () => {
    /* A form's own `title:` seeds the field for anyone starting from GitHub;
     * the deep links seed it from the app and the docs site. Let the two drift
     * and one category ends up with two title conventions, which is enough to
     * make the threads unsearchable by prefix. */
    for (const { slug, prefix } of docsCategories()) {
      const title = read(".github", "DISCUSSION_TEMPLATE", `${slug}.yml`).match(
        /^title: "(.*)"$/m
      );
      expect([slug, title?.[1]]).toEqual([slug, `${prefix} `]);
    }

    const url = new URL(askAboutChallengeUrl(CHALLENGES[0].slug));
    const form = read(
      ".github",
      "DISCUSSION_TEMPLATE",
      `${url.searchParams.get("category")}.yml`
    );
    const prefix = form.match(/^title: "(.*)"$/m)![1];
    expect(url.searchParams.get("title")).toBe(
      `${prefix}${CHALLENGES[0].title}`
    );
  });
});

describe("README.md", () => {
  const readme = read("README.md");

  it("advertises the current challenge and chapter counts", () => {
    const mismatches = findCountMismatches("README.md", readme, [
      {
        pattern: /(\d+) challenges across <b>/g,
        targets: [{ label: "challenges", expected: flags.length }],
      },
      {
        pattern: /Challenge roadmap across (\d+) chapters/g,
        targets: [{ label: "chapters", expected: CURRICULUM.length }],
      },
      {
        pattern: /(\d+) challenges across (\d+) chapters/g,
        targets: [
          { label: "challenges", expected: flags.length },
          { label: "chapters", expected: CURRICULUM.length },
        ],
      },
      {
        pattern: /(\d+) chapters, (\d+) flags/g,
        targets: [
          { label: "chapters", expected: CURRICULUM.length },
          { label: "flags", expected: flags.length },
        ],
      },
    ]);

    expect(mismatches).toEqual([]);
  });

  it("carries the comparison table of the docs site, cell for cell", () => {
    const header = readme
      .split("\n")
      .find(
        (line) =>
          line.startsWith("|") && LABS.every((lab) => line.includes(lab.name))
      );
    expect(header).toBeDefined();

    const labNames = header!
      .split("|")
      .slice(1, -1)
      .map((cell) => cell.trim());
    expect(labNames).toEqual(["", ...LABS.map((lab) => lab.name)]);

    expect(tableRows(readme, header!)).toEqual(
      COMPARISON.map((row) => [
        row.criterion,
        ...LABS.map((lab) => markdownCell(row.cells[lab.key])),
      ])
    );

    expect(readme).toContain(
      `Last verified ${LAST_VERIFIED.month}, against ${LAST_VERIFIED.against}.`
    );
  });
});

describe("EDUCATORS.md", () => {
  const educators = read("EDUCATORS.md");

  it("advertises the current challenge and chapter counts", () => {
    const mismatches = findCountMismatches("EDUCATORS.md", educators, [
      {
        pattern: /all (\d+) challenges/g,
        targets: [{ label: "challenges", expected: flags.length }],
        minMatches: 2,
      },
      {
        pattern: /grouped into (\d+) thematic chapters/g,
        targets: [{ label: "chapters", expected: CURRICULUM.length }],
      },
    ]);

    expect(mismatches).toEqual([]);
  });

  it("keeps the challenge catalog in sync with the roadmap", () => {
    const rows = tableRows(educators, "| #   | Challenge");
    expect(rows).toHaveLength(CHALLENGES.length);

    rows.forEach(([number, title, chapter, category, difficulty, time], i) => {
      const challenge = CHALLENGES[i];
      expect([title, Number(number)]).toEqual([title, i + 1]);
      expect([challenge.slug, title]).toEqual([
        challenge.slug,
        challenge.title,
      ]);
      expect([challenge.slug, chapter]).toEqual([
        challenge.slug,
        challenge.chapterTitle,
      ]);
      expect([challenge.slug, category]).toEqual([
        challenge.slug,
        CATEGORY_LABELS[challenge.category],
      ]);
      expect([challenge.slug, difficulty]).toEqual([
        challenge.slug,
        DIFFICULTY_EMOJI[challenge.difficulty],
      ]);
      expect([challenge.slug, time]).toEqual([
        challenge.slug,
        formatEstimate(challenge.estimatedMinutes),
      ]);
    });
  });

  it("lists every challenge in the OWASP coverage grid", () => {
    const rows = tableRows(educators, "| OWASP Category");
    expect(rows.length).toBeGreaterThan(0);

    const covered = rows.map(([category]) =>
      category.replace(/\*\*/g, "").trim()
    );
    for (const { slug, owasp } of flags) {
      if (!owasp) continue;
      const code = owasp.slice(0, 3);
      const line = covered.find((entry) => entry.startsWith(`${code} -`));
      expect([slug, owasp, line]).not.toEqual([slug, owasp, undefined]);
    }
  });
});
