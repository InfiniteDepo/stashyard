// SPDX-License-Identifier: Apache-2.0
// How the portal uploads a file to a repository of each format: to a path (PUT), to the format's publish
// endpoint (POST), or not at all, for formats whose packages only their own client can publish correctly. Each
// format's plan comes from the server (GET /api/v1/formats/{name}).

import { api, apiPath, artifactURL } from "./api";
import type { DistributionSetting, Feature } from "./formatFeatures";

/** A folder field: what it means, an example, and whether it is required. */
export interface FolderField {
  label: string;
  hint: string;
  placeholder?: string;
  required?: boolean;
  /** Segment count the folder must have, if fixed (e.g. 2 for "<branch>/<repository>"). */
  segments?: number;
}

export type UploadPlan =
  | {
      kind: "path";
      /** File extensions accepted (lower case, with the dot); empty for any file. */
      accept: string[];
      folder?: FolderField;
      /** Prepended to the folder in the request path. */
      prefix?: string;
      note?: string;
    }
  | { kind: "post"; accept: string[]; endpoint: string; note?: string }
  | { kind: "client"; accept: string[]; tool: string; why: string };

/** A format as the server describes it: how the portal uploads to its repositories, its OSV ecosystems, and the
 * format-specific settings its repositories have (the repository form's table of them is formatFeatures). */
export interface FormatDescriptor {
  name: string;
  upload: UploadPlan;
  ecosystems: string[];
  features: Feature[];
  distribution?: DistributionSetting;
}

/** Fetches a format's descriptor. Each format describes itself on the server, so the portal lists no formats. */
export function formatDescriptor(format: string): Promise<FormatDescriptor> {
  return api.get<FormatDescriptor>(apiPath`/formats/${format}`);
}

/** Checks a file against the plan: an error message, or null if it may be uploaded. */
export function checkFile(plan: UploadPlan, name: string): string | null {
  if (plan.kind === "client" || plan.accept.length === 0) return null;
  const lower = name.toLowerCase();
  return plan.accept.some((ext) => lower.endsWith(ext))
    ? null
    : `${name} is not a ${plan.accept.join(" or ")} file`;
}

/** Checks the folder field: an error message, or null. */
export function checkFolder(plan: UploadPlan, folder: string): string | null {
  if (plan.kind !== "path" || !plan.folder) return null;
  const segs = folder.split("/").filter((s) => s.trim() !== "");
  if (plan.folder.required && segs.length === 0) return `${plan.folder.label} is required`;
  if (segs.some((s) => s === "." || s === "..")) return `${plan.folder.label} cannot contain . or ..`;
  if (plan.folder.segments !== undefined && segs.length > 0 && segs.length !== plan.folder.segments) {
    return `${plan.folder.label} must be ${plan.folder.segments} folders, e.g. ${plan.folder.placeholder ?? ""}`;
  }
  return null;
}

/** The request for one file: method and URL. */
export function uploadRequest(
  plan: UploadPlan,
  format: string,
  repo: string,
  folder: string,
  name: string,
): { method: "PUT" | "POST"; url: string; path?: string } {
  if (plan.kind === "post") {
    return { method: "POST", url: `/${format}/${encodeURIComponent(repo)}/${plan.endpoint}` };
  }
  const parts = [
    plan.kind === "path" ? plan.prefix : undefined,
    plan.kind === "path" && plan.folder ? folder : "",
    name,
  ]
    .flatMap((p) => (p ?? "").split("/"))
    .map((s) => s.trim())
    .filter((s) => s !== "");
  const path = parts.join("/");
  return { method: "PUT", url: artifactURL(format, repo, path), path };
}
