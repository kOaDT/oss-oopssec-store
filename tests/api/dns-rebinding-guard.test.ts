import { request } from "node:http";
import { BASE_URL } from "../helpers/api";

// fetch() cannot override Host, so the request goes through node:http.
function statusWithHost(host: string): Promise<number | undefined> {
  const url = new URL("/api/files?file=readme.txt", BASE_URL);
  return new Promise((resolve, reject) => {
    request(url, { headers: { Host: host } }, (res) => {
      res.resume();
      resolve(res.statusCode);
    })
      .on("error", reject)
      .end();
  });
}

describe("DNS rebinding guard", () => {
  it("answers 421 when the Host is a hostname other than localhost", async () => {
    expect(await statusWithHost("rebind.example")).toBe(421);
  });

  it("serves the same request when the Host is the lab's own address", async () => {
    expect(await statusWithHost(new URL(BASE_URL).host)).toBe(200);
  });
});
