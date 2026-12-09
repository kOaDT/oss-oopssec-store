export type Difficulty = "EASY" | "MEDIUM" | "HARD";

/** Vulnerability class. Mirrors the `FlagCategory` enum of
 * `prisma/schema.prisma` verbatim so a consumer can join challenges.json with
 * the app's `/api/flags` on this field. Keep the two in sync: adding a value
 * here without adding it to the enum breaks that join. */
export type Category =
  | "INJECTION"
  | "AUTHENTICATION"
  | "AUTHORIZATION"
  | "REQUEST_FORGERY"
  | "INFORMATION_DISCLOSURE"
  | "INPUT_VALIDATION"
  | "CRYPTOGRAPHIC"
  | "REMOTE_CODE_EXECUTION"
  | "INSECURE_DESIGN"
  | "SUPPLY_CHAIN"
  | "OTHER";

/** Hands-on time to expect, as `[min, max]` minutes. A null max means
 * open-ended ("120+ min"); equal bounds mean a single estimate ("30 min"). */
export type EstimatedMinutes = [number, number | null];

export interface Challenge {
  title: string;
  /** `Flag.slug` in `prisma/flags.ts`. The join key between the curriculum,
   * the app's `/api/flags` and `challenges.json`. Unique across the roadmap. */
  slug: string;
  difficulty: Difficulty;
  category: Category;
  /** `cve`, `cwe` and `owasp` in `prisma/flags.ts`, mirrored here so the
   * feed can publish them without importing app code. Optional, exactly as
   * in the seed; the parity suite keeps the two copies equal. */
  cve?: string;
  cwe?: string;
  owasp?: string;
  estimatedMinutes: EstimatedMinutes;
  walkthroughSlug: string;
  /** Global challenge numbers (1-indexed across the curriculum) that the
   * learner should ideally have completed first. Rendered as a "Builds on"
   * hint on the challenge card. */
  prerequisites?: number[];
}

export interface Chapter {
  title: string;
  tagline: string;
  challenges: Challenge[];
}

export const CURRICULUM: Chapter[] = [
  {
    title: "Reconnaissance & Disclosure",
    tagline: "Most attacks start with reading, not exploiting.",
    challenges: [
      {
        title: "Public env variable leak",
        slug: "public-env-variable",
        difficulty: "EASY",
        category: "INFORMATION_DISCLOSURE",
        cwe: "CWE-200",
        owasp: "A02:2025",
        estimatedMinutes: [15, 20],
        walkthroughSlug: "next-public-env-variable-leak",
      },
      {
        title: "Information disclosure via API errors",
        slug: "information-disclosure-api-error",
        difficulty: "EASY",
        category: "INFORMATION_DISCLOSURE",
        cwe: "CWE-209",
        owasp: "A02:2025",
        estimatedMinutes: [15, 20],
        walkthroughSlug: "information-disclosure-api-error",
      },
      {
        title: "Plaintext passwords in logs",
        slug: "plaintext-password-in-logs",
        difficulty: "MEDIUM",
        category: "INFORMATION_DISCLOSURE",
        cwe: "CWE-532",
        owasp: "A09:2025",
        estimatedMinutes: [30, 30],
        walkthroughSlug: "plaintext-password-in-logs",
      },
      {
        title: "Exposed .git repository",
        slug: "exposed-git-repository",
        difficulty: "MEDIUM",
        category: "INFORMATION_DISCLOSURE",
        cwe: "CWE-527",
        owasp: "A02:2025",
        estimatedMinutes: [20, 30],
        walkthroughSlug: "exposed-git-repository",
      },
      {
        title: "Exposed MCP config",
        slug: "exposed-mcp-config",
        difficulty: "MEDIUM",
        category: "INFORMATION_DISCLOSURE",
        cwe: "CWE-538",
        owasp: "A02:2025",
        estimatedMinutes: [30, 45],
        walkthroughSlug: "exposed-mcp-config",
      },
    ],
  },
  {
    title: "Broken Access Control",
    tagline: "The bug almost every API has somewhere.",
    challenges: [
      {
        title: "Insecure Direct Object Reference (IDOR)",
        slug: "insecure-direct-object-reference",
        difficulty: "EASY",
        category: "AUTHORIZATION",
        cwe: "CWE-639",
        owasp: "A01:2025",
        estimatedMinutes: [20, 30],
        walkthroughSlug: "idor-order-privacy-breach",
      },
      {
        title: "Open redirect to login bypass",
        slug: "open-redirect",
        difficulty: "EASY",
        category: "INPUT_VALIDATION",
        cwe: "CWE-601",
        owasp: "A01:2025",
        estimatedMinutes: [20, 30],
        walkthroughSlug: "open-redirect-login-bypass",
      },
      {
        title: "Broken Object Level Authorization (BOLA)",
        slug: "broken-object-level-authorization",
        difficulty: "MEDIUM",
        category: "AUTHORIZATION",
        cwe: "CWE-639",
        owasp: "A01:2025",
        estimatedMinutes: [45, 60],
        walkthroughSlug: "bola-wishlist-access",
      },
      {
        title: "Broken Function Level Authorization (live stream hijack)",
        slug: "broken-function-level-authorization",
        difficulty: "MEDIUM",
        category: "AUTHORIZATION",
        cwe: "CWE-862",
        owasp: "A01:2025",
        estimatedMinutes: [45, 60],
        walkthroughSlug: "live-stream-hijack",
        prerequisites: [1, 3],
      },
      {
        title: "Path traversal in document API",
        slug: "path-traversal",
        difficulty: "MEDIUM",
        category: "INPUT_VALIDATION",
        cwe: "CWE-22",
        owasp: "A01:2025",
        estimatedMinutes: [30, 45],
        walkthroughSlug: "path-traversal-documents-api",
      },
    ],
  },
  {
    title: "Trusting the Client",
    tagline: "Whatever the browser sends, the server has to verify.",
    challenges: [
      {
        title: "Client-side price manipulation",
        slug: "client-side-price-manipulation",
        difficulty: "MEDIUM",
        category: "INPUT_VALIDATION",
        cwe: "CWE-602",
        owasp: "A06:2025",
        estimatedMinutes: [30, 45],
        walkthroughSlug: "client-side-price-manipulation",
      },
      {
        title: "Mass assignment to admin role",
        slug: "mass-assignment",
        difficulty: "MEDIUM",
        category: "INPUT_VALIDATION",
        cwe: "CWE-915",
        owasp: "A08:2025",
        estimatedMinutes: [45, 60],
        walkthroughSlug: "mass-assignment-admin-privilege-escalation",
      },
      {
        title: "Middleware bypass (CVE-2025-29927)",
        slug: "middleware-authorization-bypass",
        difficulty: "MEDIUM",
        category: "AUTHORIZATION",
        cve: "CVE-2025-29927",
        cwe: "CWE-285",
        owasp: "A01:2025",
        estimatedMinutes: [30, 45],
        walkthroughSlug: "middleware-authorization-bypass-cve-2025-29927",
      },
      {
        title: "Race condition coupon abuse",
        slug: "race-condition-coupon-abuse",
        difficulty: "HARD",
        category: "INSECURE_DESIGN",
        cwe: "CWE-362",
        owasp: "A06:2025",
        estimatedMinutes: [45, 90],
        walkthroughSlug: "race-condition-coupon-abuse",
      },
    ],
  },
  {
    title: "Cross-Site Attacks",
    tagline: "Your input, running in someone else's browser.",
    challenges: [
      {
        title: "Stored XSS in product reviews",
        slug: "cross-site-scripting-xss",
        difficulty: "EASY",
        category: "INJECTION",
        cwe: "CWE-79",
        owasp: "A05:2025",
        estimatedMinutes: [30, 45],
        walkthroughSlug: "stored-xss-product-reviews",
      },
      {
        title: "Self-XSS in profile bio",
        slug: "self-xss-profile-injection",
        difficulty: "EASY",
        category: "INJECTION",
        cwe: "CWE-79",
        owasp: "A05:2025",
        estimatedMinutes: [20, 30],
        walkthroughSlug: "self-xss-csrf-profile-takeover",
      },
      {
        title: "CSRF on admin order update",
        slug: "cross-site-request-forgery",
        difficulty: "MEDIUM",
        category: "REQUEST_FORGERY",
        cwe: "CWE-352",
        owasp: "A01:2025",
        estimatedMinutes: [45, 60],
        walkthroughSlug: "csrf-admin-order-update",
      },
      {
        title: "CSRF + Self-XSS profile takeover",
        slug: "csrf-profile-takeover-chain",
        difficulty: "HARD",
        category: "REQUEST_FORGERY",
        cwe: "CWE-352",
        owasp: "A01:2025",
        estimatedMinutes: [90, 120],
        walkthroughSlug: "self-xss-csrf-profile-takeover",
        prerequisites: [16, 17],
      },
    ],
  },
  {
    title: "SQL Injection Deep Dive",
    tagline: "One quote, one query, one breach.",
    challenges: [
      {
        title: "SQL injection in order search",
        slug: "sql-injection",
        difficulty: "MEDIUM",
        category: "INJECTION",
        cwe: "CWE-89",
        owasp: "A05:2025",
        estimatedMinutes: [30, 45],
        walkthroughSlug: "sql-injection-writeup",
      },
      {
        title: "Product search SQLi",
        slug: "product-search-sql-injection",
        difficulty: "MEDIUM",
        category: "INJECTION",
        cwe: "CWE-89",
        owasp: "A05:2025",
        estimatedMinutes: [30, 45],
        walkthroughSlug: "product-search-sql-injection",
      },
      {
        title: "X-Forwarded-For SQLi",
        slug: "x-forwarded-for-sql-injection",
        difficulty: "HARD",
        category: "INJECTION",
        cwe: "CWE-89",
        owasp: "A05:2025",
        estimatedMinutes: [60, 90],
        walkthroughSlug: "x-forwarded-for-sql-injection",
        prerequisites: [19, 20],
      },
      {
        title: "Second-order SQL injection",
        slug: "second-order-sql-injection",
        difficulty: "HARD",
        category: "INJECTION",
        cwe: "CWE-89",
        owasp: "A05:2025",
        estimatedMinutes: [60, 90],
        walkthroughSlug: "second-order-sql-injection",
        prerequisites: [19, 20],
      },
    ],
  },
  {
    title: "Parsers Behaving Badly",
    tagline: "Parsers go where your business logic can't.",
    challenges: [
      {
        title: "Malicious file upload (SVG XSS)",
        slug: "malicious-file-upload",
        difficulty: "HARD",
        category: "INJECTION",
        cwe: "CWE-434",
        owasp: "A06:2025",
        estimatedMinutes: [45, 60],
        walkthroughSlug: "malicious-file-upload-stored-xss",
      },
      {
        title: "XXE in supplier order import",
        slug: "xxe-supplier-order-import",
        difficulty: "HARD",
        category: "INJECTION",
        cwe: "CWE-611",
        owasp: "A02:2025",
        estimatedMinutes: [45, 60],
        walkthroughSlug: "xxe-supplier-order-import",
      },
    ],
  },
  {
    title: "Authentication Failures",
    tagline: "Login is a feature. Auth is a system.",
    challenges: [
      {
        title: "Weak JWT secret",
        slug: "weak-jwt-secret",
        difficulty: "MEDIUM",
        category: "AUTHENTICATION",
        cwe: "CWE-347",
        owasp: "A04:2025",
        estimatedMinutes: [45, 60],
        walkthroughSlug: "jwt-weak-secret-admin-bypass",
      },
      {
        title: "Brute force, no rate limiting",
        slug: "brute-force-no-rate-limiting",
        difficulty: "MEDIUM",
        category: "AUTHENTICATION",
        cwe: "CWE-307",
        owasp: "A07:2025",
        estimatedMinutes: [30, 45],
        walkthroughSlug: "brute-force-no-rate-limiting",
      },
      {
        title: "Session fixation",
        slug: "session-fixation-weak-session-management",
        difficulty: "MEDIUM",
        category: "AUTHENTICATION",
        cwe: "CWE-384",
        owasp: "A07:2025",
        estimatedMinutes: [60, 90],
        walkthroughSlug: "session-fixation-weak-session-management",
      },
      {
        title: "Insecure password reset",
        slug: "insecure-password-reset",
        difficulty: "MEDIUM",
        category: "AUTHENTICATION",
        cwe: "CWE-640",
        owasp: "A07:2025",
        estimatedMinutes: [45, 60],
        walkthroughSlug: "insecure-password-reset",
      },
    ],
  },
  {
    title: "Server-Side Request Forgery",
    tagline: "Make the server fetch what you can't.",
    challenges: [
      {
        title: "SSRF internal page access",
        slug: "server-side-request-forgery",
        difficulty: "MEDIUM",
        category: "REQUEST_FORGERY",
        cwe: "CWE-918",
        owasp: "A10:2021",
        estimatedMinutes: [45, 60],
        walkthroughSlug: "ssrf-internal-page-access",
      },
    ],
  },
  {
    title: "Cryptography Done Wrong",
    tagline: "Modern crypto is safe by default. Until it isn't.",
    challenges: [
      {
        title: "Weak MD5 password hashing",
        slug: "weak-md5-hashing",
        difficulty: "MEDIUM",
        category: "CRYPTOGRAPHIC",
        cwe: "CWE-328",
        owasp: "A04:2025",
        estimatedMinutes: [30, 45],
        walkthroughSlug: "weak-md5-hashing-admin-compromise",
      },
      {
        title: "Insecure randomness in gift cards",
        slug: "insecure-randomness-gift-card",
        difficulty: "MEDIUM",
        category: "CRYPTOGRAPHIC",
        cwe: "CWE-338",
        owasp: "A04:2025",
        estimatedMinutes: [45, 60],
        walkthroughSlug: "insecure-randomness-gift-card",
      },
      {
        title: "AES-CBC padding oracle",
        slug: "aes-cbc-padding-oracle",
        difficulty: "HARD",
        category: "CRYPTOGRAPHIC",
        cwe: "CWE-327",
        owasp: "A04:2025",
        estimatedMinutes: [90, 120],
        walkthroughSlug: "aes-cbc-padding-oracle-forged-share-token",
      },
      {
        title: "JWT algorithm confusion (partner API)",
        slug: "jwt-algorithm-confusion",
        difficulty: "HARD",
        category: "CRYPTOGRAPHIC",
        cwe: "CWE-347",
        owasp: "A04:2025",
        estimatedMinutes: [90, 120],
        walkthroughSlug: "jwt-algorithm-confusion-partner-api",
        prerequisites: [25],
      },
    ],
  },
  {
    title: "AI & LLM Security",
    tagline: "The new attack surface nobody trained for.",
    challenges: [
      {
        title: "Prompt injection in AI assistant",
        slug: "prompt-injection-ai-assistant",
        difficulty: "MEDIUM",
        category: "INJECTION",
        cwe: "CWE-77",
        owasp: "A05:2025",
        estimatedMinutes: [60, 90],
        walkthroughSlug: "prompt-injection-ai-assistant",
      },
      {
        title: "MCP malicious server",
        slug: "mcp-malicious-server",
        difficulty: "HARD",
        category: "INJECTION",
        cwe: "CWE-77",
        owasp: "A05:2025",
        estimatedMinutes: [90, 120],
        walkthroughSlug: "mcp-malicious-server",
      },
    ],
  },
  {
    title: "Supply Chain & Framework",
    tagline: "Your code is fine. The 800 packages around it aren't.",
    challenges: [
      {
        title: "npm typosquat",
        slug: "npm-supply-chain-typosquat",
        difficulty: "HARD",
        category: "SUPPLY_CHAIN",
        cwe: "CWE-829",
        owasp: "A03:2025",
        estimatedMinutes: [60, 90],
        walkthroughSlug: "supply-chain-poisoned-rules-chain",
      },
      {
        title: "AI rules file backdoor",
        slug: "ai-rules-file-backdoor",
        difficulty: "MEDIUM",
        category: "SUPPLY_CHAIN",
        cwe: "CWE-798",
        owasp: "A07:2025",
        estimatedMinutes: [20, 30],
        walkthroughSlug: "supply-chain-poisoned-rules-chain",
      },
      {
        title: "react2shell (CVE-2025-55182)",
        slug: "react2shell",
        difficulty: "HARD",
        category: "REMOTE_CODE_EXECUTION",
        cve: "CVE-2025-55182",
        cwe: "CWE-502",
        owasp: "A08:2025",
        estimatedMinutes: [120, null],
        walkthroughSlug: "react2shell-cve-2025-55182",
      },
    ],
  },
];

export const TOTAL_CHALLENGES = CURRICULUM.reduce(
  (sum, chapter) => sum + chapter.challenges.length,
  0
);

export const CHALLENGES_BY_DIFFICULTY = CURRICULUM.flatMap(
  c => c.challenges
).reduce<Record<Difficulty, number>>(
  (acc, ch) => {
    acc[ch.difficulty] += 1;
    return acc;
  },
  { EASY: 0, MEDIUM: 0, HARD: 0 }
);
