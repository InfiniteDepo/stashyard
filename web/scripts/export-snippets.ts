// SPDX-License-Identifier: Apache-2.0
// Prints the Set me up snippets of repositories as JSON, for the client tests that run them
// (test/clients/snippets.sh). Reads {"origin": "...", "repositories": [<repository as the API returns it>]} on
// standard input and writes {"<name>": [{"title": "...", "code": "..."}]}.
//
//   node web/scripts/export-snippets.ts < input.json

import { snippets } from "../src/snippets.ts";
import type { Repository } from "../src/types.ts";

const chunks: Buffer[] = [];
for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
const input = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
  origin: string;
  repositories: Repository[];
};
const out: Record<string, ReturnType<typeof snippets>> = {};
for (const rp of input.repositories) out[rp.name] = snippets(rp, input.origin);
process.stdout.write(JSON.stringify(out, null, 2) + "\n");
