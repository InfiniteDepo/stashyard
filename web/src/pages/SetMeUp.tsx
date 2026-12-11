// SPDX-License-Identifier: Apache-2.0
// Client configuration snippets for each format.

import type { Repository } from "../types";

export interface Snippet {
  title: string;
  code: string;
}

/** Returns the client snippets for a repository; origin is the server URL users reach. */
export function snippets(rp: Repository, origin: string): Snippet[] {
  const url = `${origin}/${rp.format}/${rp.name}`;
  const auth = rp.anonymousRead ? "" : ` -u "$USER:$API_KEY"`;
  switch (rp.format) {
    case "generic": {
      const out: Snippet[] = [{ title: "Download a file", code: `curl -fLO${auth} ${url}/path/to/file.tgz` }];
      if (rp.kind !== "remote") {
        out.push({
          title: "Upload a file",
          code: `curl -f -u "$USER:$API_KEY" -T file.tgz ${url}/path/to/file.tgz`,
        });
        out.push({
          title: "Upload with a checksum the server verifies",
          code:
            `curl -f -u "$USER:$API_KEY" -T app-1.2.0.tgz \\\n` +
            `  -H "X-Checksum-Sha256: $(sha256sum app-1.2.0.tgz | cut -d' ' -f1)" \\\n` +
            `  ${url}/app/1.2.0/app-1.2.0.tgz`,
        });
      }
      return out;
    }
    default:
      return [{ title: "Repository URL", code: url }];
  }
}

export function SetMeUp({ rp }: { rp: Repository }) {
  const list = snippets(rp, window.location.origin);
  return (
    <>
      <p>
        Point your client at <code>{`${window.location.origin}/${rp.format}/${rp.name}`}</code>.
        {!rp.anonymousRead && (
          <>
            {" "}
            Authenticate with your username and an API key (create one under <a href="/ui/tokens">API keys</a>
            ).
          </>
        )}
      </p>
      {list.map((s) => (
        <section key={s.title}>
          <h2>{s.title}</h2>
          <pre>
            <code>{s.code}</code>
          </pre>
          <button type="button" onClick={() => void navigator.clipboard?.writeText(s.code)}>
            Copy<span className="visually-hidden"> {s.title}</span>
          </button>
        </section>
      ))}
    </>
  );
}
