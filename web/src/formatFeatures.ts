// SPDX-License-Identifier: Apache-2.0
// The format-specific repository settings the repository form shows, in one place: the form names no format. The
// server registers the same for each format (repo.RegisterFeatures, repo.RegisterDistributions) and describes them
// at GET /api/v1/formats/{name}; an end-to-end test checks this table against it. A format with none needs no row.

/** A repository setting or operation that applies to some formats only, named as the server names it. */
export type Feature =
  "local.versionPolicy" | "local.exportTargets" | "remote.cloudAuth" | "remote.sumdbKeys" | "promotion";

/** A format's distribution setting: an example setting (its first word is the placeholder), and a note. */
export interface DistributionSetting {
  example: string;
  note?: string;
}

export interface FormatFeatures {
  features: Feature[];
  distribution?: DistributionSetting;
}

/** The formats with format-specific repository settings. */
export const formatFeatures: Readonly<Record<string, FormatFeatures>> = {
  apk: {
    features: [],
    distribution: {
      example: "alpine:v3.18",
      note: "apk packages under a release branch such as v3.18/ are checked without it",
    },
  },
  apt: { features: [], distribution: { example: "debian:12 or ubuntu:22.04" } },
  docker: { features: ["remote.cloudAuth"] },
  generic: { features: ["local.exportTargets", "promotion"] },
  go: { features: ["remote.sumdbKeys"] },
  maven: { features: ["local.versionPolicy"] },
  rpm: {
    features: [],
    distribution: {
      example: "rocky:9 or almalinux:9",
      note: "rhel, amzn, sles and opensuse-leap packages are checked against the Trivy DB, when it is enabled",
    },
  },
};

/** Whether repositories of a format have a feature. */
export function hasFeature(format: string, f: Feature): boolean {
  return Object.hasOwn(formatFeatures, format) && (formatFeatures[format]?.features.includes(f) ?? false);
}

/** The distribution setting of a format's repositories, if they have one. */
export function distributionOf(format: string): DistributionSetting | undefined {
  return Object.hasOwn(formatFeatures, format) ? formatFeatures[format]?.distribution : undefined;
}
