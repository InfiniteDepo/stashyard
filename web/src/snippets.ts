// SPDX-License-Identifier: Apache-2.0
// Client configuration snippets for a repository's Set me up page. Each format makes its own on the server; the
// registry client tests run them with the real clients (test/clients/snippets.sh).

import { api, apiPath, qs } from "./api";

export interface Snippet {
  title: string;
  code: string;
}

export interface Snippets {
  /** The address clients use for the repository: a URL, or for container images a registry name. */
  url: string;
  snippets: Snippet[];
}

/** Fetches the client snippets for a repository; origin is the server URL users reach. */
export function snippets(name: string, origin: string): Promise<Snippets> {
  return api.get<Snippets>(apiPath`/repositories/${name}/snippets` + qs({ origin }));
}
