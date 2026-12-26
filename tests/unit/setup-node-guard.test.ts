import {
  PACKAGE_JSON,
  removeSandboxes,
  runSetup,
} from "../helpers/setup-sandbox";

const REQUIRED_MAJOR = Number(
  JSON.parse(PACKAGE_JSON).engines.node.match(/\d+/)[0]
);
const OLDER_NODE = `v${REQUIRED_MAJOR - 1}.20.2`;

const withEnginesNode = (range: string) =>
  JSON.stringify({ engines: { node: range } }, null, 2);

describe("npm run setup Node version guard", () => {
  afterEach(removeSandboxes);

  it("refuses the major just below engines.node before touching anything", () => {
    const result = runSetup({ node: OLDER_NODE });

    expect(result.status).toBe(1);
    expect(result.stderr).toContain(
      `needs Node.js ${REQUIRED_MAJOR} or newer, but this is ${OLDER_NODE}`
    );
    expect(result.calls).toBe("");
    expect(result.envCreated).toBe(false);
  });

  it.each([
    `^${REQUIRED_MAJOR}`,
    `${REQUIRED_MAJOR}.x`,
    `>= ${REQUIRED_MAJOR}`,
  ])("reads the minimum major from an engines.node of %s", (range) => {
    const result = runSetup({
      node: OLDER_NODE,
      packageJson: withEnginesNode(range),
    });

    expect(result.status).toBe(1);
    expect(result.stderr).toContain(`needs Node.js ${REQUIRED_MAJOR} or newer`);
    expect(result.calls).toBe("");
  });

  it("stops when engines.node holds no version number", () => {
    const result = runSetup({
      node: `v${REQUIRED_MAJOR}.0.0`,
      packageJson: withEnginesNode("lts/*"),
    });

    expect(result.status).toBe(1);
    expect(result.stderr).toContain(
      "Could not read the minimum Node.js major from engines.node"
    );
    expect(result.calls).toBe("");
    expect(result.envCreated).toBe(false);
  });

  it("proceeds with the install on the minimum supported major", () => {
    const result = runSetup({ node: `v${REQUIRED_MAJOR}.0.0` });

    expect(result.status).toBe(0);
    expect(result.calls).toContain("npm install");
  });
});
