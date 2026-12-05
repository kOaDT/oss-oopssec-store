import { isAllowedHost } from "../../lib/host-guard";

describe("isAllowedHost", () => {
  it.each(["localhost", "localhost:3000", "LOCALHOST:3000"])(
    "accepts localhost: %s",
    (host) => {
      expect(isAllowedHost(host)).toBe(true);
    }
  );

  it.each([
    "127.0.0.1",
    "127.0.0.1:3000",
    "0.0.0.0:3000",
    "192.168.1.10:3000",
    "[::1]",
    "[::1]:3000",
  ])("accepts an IP literal, which cannot be rebound: %s", (host) => {
    expect(isAllowedHost(host)).toBe(true);
  });

  it.each([
    "rebind.example",
    "7f000001.c0a80001.rbndr.us:3000",
    "127.0.0.1.nip.io:3000",
    "localhost.evil.example:3000",
  ])("rejects any other hostname: %s", (host) => {
    expect(isAllowedHost(host)).toBe(false);
  });

  it.each([undefined, "", "[::1", "::1"])(
    "rejects a missing or malformed Host: %s",
    (host) => {
      expect(isAllowedHost(host)).toBe(false);
    }
  );
});
