// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { distributionOf, formatFeatures, hasFeature, type Feature } from "./formatFeatures";

// The 29 formats, and names that are not formats (including ones every object has).
const names = [
  "ansible", "apk", "apt", "bazel", "cargo", "chef", "cocoapods", "composer", "conan", "conda", "cran", "docker", "generic", "gitlfs",
  "go", "helm", "hex", "huggingface", "maven", "npm", "nuget", "pub", "puppet", "pypi", "rpm", "rubygems", "swift", "terraform",
  "vagrant", "", "no-such-format", "constructor", "toString", "__proto__", "hasOwnProperty",
]; // prettier-ignore

describe("format features", () => {
  // A frozen copy of the format checks the repository form made before they moved to formatFeatures.
  const legacyDistributions: Record<string, string> = {
    apt: "debian:12 or ubuntu:22.04",
    apk: "alpine:v3.18",
    rpm: "rocky:9 or almalinux:9",
  };
  const notes: Record<string, string> = {
    apk: "apk packages under a release branch such as v3.18/ are checked without it",
    // Added with the Trivy DB as an advisory source: a note, not a change of a check the form made.
    rpm: "rhel, amzn, sles and opensuse-leap packages are checked against the Trivy DB, when it is enabled",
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
      expect(d?.note, f).toBe(Object.hasOwn(notes, f) ? notes[f] : undefined);
    }
  });

  it("name only formats with a setting of their own", () => {
    for (const [f, ff] of Object.entries(formatFeatures)) {
      expect(ff.features.length > 0 || ff.distribution !== undefined, f).toBe(true);
    }
  });
});
