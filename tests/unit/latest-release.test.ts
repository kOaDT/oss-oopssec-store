import { readFileSync } from "fs";
import { join } from "path";
import { parseLatestRelease } from "../../docs/src/utils/getLatestRelease";

const entry = (version: string, date: string) =>
  `## [${version}] - ${date}\n\n[Release notes](https://example.test/${version})\n`;

describe("parseLatestRelease", () => {
  it("announces a major release for 30 days after its release day", () => {
    expect(parseLatestRelease(entry("v3.0.0", "2026-12-30"))).toEqual({
      version: "v3.0.0",
      until: "2027-01-30T00:00:00.000Z",
    });
  });

  it("announces a minor release for 7 days after its release day", () => {
    expect(parseLatestRelease(entry("v2.26.0", "2026-11-28")).until).toBe(
      "2026-12-06T00:00:00.000Z"
    );
  });

  it("announces a patch release for 1 day after its release day", () => {
    expect(parseLatestRelease(entry("v2.26.1", "2026-12-05")).until).toBe(
      "2026-12-07T00:00:00.000Z"
    );
  });

  it("announces the first entry, the newest one", () => {
    const changelog = `# Changelog\n\n${entry("v3.0.0", "2026-12-30")}\n${entry("v2.26.1", "2026-12-05")}`;
    expect(parseLatestRelease(changelog).version).toBe("v3.0.0");
  });

  it("rejects a changelog without a release entry, comparison links aside", () => {
    const changelog =
      "# Changelog\n\n[v3.0.0]: https://example.test/compare/v2.26.1...v3.0.0\n";
    expect(() => parseLatestRelease(changelog)).toThrow(
      'must read "## [vX.Y.Z] - YYYY-MM-DD"'
    );
  });

  it("rejects a malformed newest entry rather than announcing an older one", () => {
    const changelog = `# Changelog\n\n## [v3.1.0-rc.1] - 2027-01-10\n\n${entry("v3.0.0", "2026-12-30")}`;
    expect(() => parseLatestRelease(changelog)).toThrow(
      'not "## [v3.1.0-rc.1] - 2027-01-10"'
    );
  });

  it.each(["2026-13-01", "2026-02-30"])(
    "rejects %s, a date that does not exist",
    (date) => {
      expect(() => parseLatestRelease(entry("v3.0.0", date))).toThrow(
        `invalid date, ${date}`
      );
    }
  );

  it("reads the changelog of the repository", () => {
    const changelog = readFileSync(
      join(__dirname, "..", "..", "CHANGELOG.md"),
      "utf8"
    );
    expect(parseLatestRelease(changelog).version).toMatch(/^v\d+\.\d+\.\d+$/);
  });
});
