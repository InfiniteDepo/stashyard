// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { apiPath, qs } from "./api";

describe("api paths", () => {
  it("encodes every interpolated value as one segment", () => {
    const name = "../users/bob?x=1#";
    expect(apiPath`/repositories/${name}/artifact`).toBe(
      "/repositories/..%2Fusers%2Fbob%3Fx%3D1%23/artifact",
    );
    expect(apiPath`/tokens/${42}/rotate`).toBe("/tokens/42/rotate");
    expect(apiPath`/users/${"a@b"}` + qs({ q: "x y" })).toBe("/users/a%40b?q=x+y");
  });
});
