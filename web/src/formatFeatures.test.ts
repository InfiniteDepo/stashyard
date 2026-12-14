// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { distributionOf, formatFeatures, hasFeature, type Feature } from "./formatFeatures";

// The 25 formats, and names that are not formats (including ones every object has).
const names = [
  "ansible", "apk", "apt", "cargo", "cocoapods", "composer", "conan", "conda", "cran", "docker", "generic", "gitlfs",
  "go", "helm", "huggingface", "maven", "npm", "nuget", "pub", "pypi", "rpm", "rubygems", "swift", "terraform",
  "vagrant", "", "no-such-format", "constructor", "toString", "__proto__", "hasOwnProperty",
]; // prettier-ignore

describe("format features", () => {
  // A frozen copy of the format checks the repository form made before they moved to formatFeatures.
  const legacyDistributions: Record<string, string> = {
    apt: "debian:12 or ubuntu:22.04",
    apk: "alpine:v3.18",
    rpm: "rocky:9 or almalinux:9",
  };
  const legacy: Record<Feature, (f: string) => boolean> = {
    "local.versionPolicy": (f) => f === "maven",
    "local.exportTargets": (f) => f === "generic",
    "remote.cloudAuth": (f) => f === "docker",
    "remote.sumdbKeys": (f) => f === "go",
    // The portal had no promotion check; the server's is for generic repositories only.
    promotion: (f) => f === "generic",
  };

  it("are the format checks the form made before", () => {
    for (const f of names) {
      for (const [feature, had] of Object.entries(legacy)) {
        expect(hasFeature(f, feature as Feature), `${f} ${feature}`).toBe(had(f));
      }
      const d = distributionOf(f);
      expect(d?.example, f).toBe(Object.hasOwn(legacyDistributions, f) ? legacyDistributions[f] : undefined);
      expect(d?.note, f).toBe(
        f === "apk" ? "apk packages under a release branch such as v3.18/ are checked without it" : undefined,
      );
    }
  });

  it("name only formats with a setting of their own", () => {
    for (const [f, ff] of Object.entries(formatFeatures)) {
      expect(ff.features.length > 0 || ff.distribution !== undefined, f).toBe(true);
    }
  });
});
