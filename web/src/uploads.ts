// SPDX-License-Identifier: Apache-2.0
// How the portal uploads a file to a repository of each format: to a path (PUT), to the format's publish
// endpoint (POST), or not at all, for formats whose packages only their own client can publish correctly.

import { artifactURL } from "./api";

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
  | { kind: "client"; tool: string; why: string };

const anyFolder: FolderField = {
  label: "Folder",
  hint: "Where in the repository the files go, e.g. releases/1.0. Empty means the top level.",
};

/** The upload plan of each format. Formats not listed are published with their client. */
const plans: Record<string, UploadPlan> = {
  generic: { kind: "path", accept: [], folder: anyFolder },
  maven: {
    kind: "path",
    accept: [],
    folder: {
      label: "Folder",
      hint: "The group, artifact and version as folders. Upload the POM with the artifact; checksums are added for you.",
      placeholder: "org/example/lib/1.0.0",
      required: true,
    },
  },
  apk: {
    kind: "path",
    accept: [".apk"],
    folder: {
      label: "Branch and repository",
      hint: "Where the package is listed; its architecture comes from the package.",
      placeholder: "v3.20/main",
      required: true,
      segments: 2,
    },
  },
  apt: {
    kind: "path",
    accept: [".deb"],
    folder: {
      label: "Distribution and component",
      hint: "Where the package is listed; its architecture comes from the package.",
      placeholder: "stable/main",
      required: true,
      segments: 2,
    },
    prefix: "upload",
  },
  rpm: {
    kind: "path",
    accept: [".rpm"],
    folder: {
      label: "Folder",
      hint: "The repository directory clients point at, e.g. el9/x86_64. The file is named from its header.",
      placeholder: "el9/x86_64",
    },
  },
  conda: {
    kind: "path",
    accept: [".conda", ".tar.bz2"],
    note: "The package goes in the subdir its info/index.json names.",
  },
  cran: {
    kind: "path",
    accept: [".tar.gz"],
    prefix: "src/contrib",
    note: "Source packages named <package>_<version>.tar.gz. Upload binary packages with the API.",
  },
  composer: {
    kind: "path",
    accept: [".zip"],
    note: "A zip archive with composer.json; its name and version name the package.",
  },
  helm: {
    kind: "post",
    accept: [".tgz"],
    endpoint: "api/charts",
    note: "Chart archives from helm package; Chart.yaml names the chart and version.",
  },
  rubygems: {
    kind: "post",
    accept: [".gem"],
    endpoint: "api/v1/gems",
    note: "Gems built with gem build; the specification names the gem and version.",
  },
};

/** Formats published with their own tool, and why the portal does not upload them. */
const clients: Record<string, [tool: string, why: string]> = {
  npm: ["npm publish", "a publish sends the package.json metadata the registry needs along with the tarball"],
  docker: ["docker push", "an image is a manifest and its layers, pushed blob by blob"],
  pypi: ["twine upload", "an upload carries the distribution's metadata as form fields"],
  nuget: ["dotnet nuget push", "a push uses the NuGet client's API key and package protocol"],
  cargo: ["cargo publish", "a publish sends the crate's metadata with the crate file"],
  go: ["the module zip API", "a module version is a zip with its go.mod and the module path in its paths"],
  terraform: [
    "the module upload API",
    "a module version's address is its namespace, name, system and version",
  ],
  conan: ["conan upload", "a package is a recipe, revisions and binaries uploaded file by file"],
  pub: ["dart pub publish", "a publish is a multi-step upload the client drives"],
  swift: ["swift package-registry publish", "a release carries its metadata and signature"],
  vagrant: ["the box API", "a box is a version, provider and architecture"],
  huggingface: ["huggingface-cli upload", "a model is a git-like repository of files at a revision"],
  ansible: ["ansible-galaxy collection publish", "a collection is published through the Galaxy import API"],
  gitlfs: ["git lfs push", "objects are uploaded by git lfs through the batch API"],
  cocoapods: ["the pod archive API", "a pod version's archive is stored under its name and version"],
};

export function uploadPlan(format: string): UploadPlan {
  const p = plans[format];
  if (p) return p;
  const [tool, why] = clients[format] ?? ["the format's client", "this format needs its own client"];
  return { kind: "client", tool, why };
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
