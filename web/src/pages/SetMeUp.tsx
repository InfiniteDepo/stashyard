// SPDX-License-Identifier: Apache-2.0
// The Set me up tab: copy-paste client configuration for a repository.

import { clientURL, snippets } from "../snippets";
import type { Repository } from "../types";

export function SetMeUp({ rp }: { rp: Repository }) {
  const list = snippets(rp, window.location.origin);
  return (
    <>
      <p>
        Point your client at <code>{clientURL(rp, window.location.origin)}</code>.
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
