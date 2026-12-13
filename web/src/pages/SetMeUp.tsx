// SPDX-License-Identifier: Apache-2.0
// The Set me up tab: copy-paste client configuration for a repository.

import { Await } from "../components";
import { useAsync } from "../hooks";
import { snippets } from "../snippets";
import type { Repository } from "../types";

export function SetMeUp({ rp }: { rp: Repository }) {
  const state = useAsync(() => snippets(rp.name, window.location.origin), [rp.name]);
  return (
    <Await state={state}>
      {({ url, snippets: list }) => (
        <>
          <p>
            Point your client at <code>{url}</code>.
            {!rp.anonymousRead && (
              <>
                {" "}
                Authenticate with your username and an API key (create one under{" "}
                <a href="/ui/tokens">API keys</a>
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
      )}
    </Await>
  );
}
