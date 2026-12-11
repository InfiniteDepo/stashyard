// SPDX-License-Identifier: Apache-2.0
// Client configuration snippets for each format.

import type { Repository } from "../types";

export interface Snippet {
  title: string;
  code: string;
}

/** Returns the address clients use for a repository: a URL, or for container images a registry name. */
export function clientURL(rp: Repository, origin: string): string {
  if (rp.format === "docker") return `${origin.replace(/^https?:\/\//, "")}/${rp.name}`;
  return `${origin}/${rp.format}/${rp.name}`;
}

/** Returns the client snippets for a repository; origin is the server URL users reach. */
export function snippets(rp: Repository, origin: string): Snippet[] {
  const url = clientURL(rp, origin);
  const auth = rp.anonymousRead ? "" : ` -u "$USER:$API_KEY"`;
  switch (rp.format) {
    case "docker": {
      const host = origin.replace(/^https?:\/\//, "");
      // Docker Hub's official images live under library/ upstream; a remote of it maps short names too.
      const image = rp.kind === "remote" ? "library/alpine:3" : "team/app:1.0";
      const out: Snippet[] = [
        { title: "Log in with your username and an API key", code: `docker login ${host}` },
        { title: "Pull an image", code: `docker pull ${url}/${image}` },
      ];
      if (rp.kind !== "remote") {
        out.push({
          title: "Push an image",
          code: `docker tag app:1.0 ${url}/team/app:1.0\ndocker push ${url}/team/app:1.0`,
        });
        out.push({
          title: "Push and pull a Helm chart",
          code:
            `helm registry login ${host}\n` +
            `helm push mychart-0.1.0.tgz oci://${url}/charts\n` +
            `helm pull oci://${url}/charts/mychart --version 0.1.0`,
        });
      }
      if (origin.startsWith("http://") && !/^http:\/\/(localhost|127\.0\.0\.1)(:|$)/.test(origin)) {
        out.push({
          title: "Allow this plain-HTTP registry (Docker daemon.json)",
          code: JSON.stringify({ "insecure-registries": [host] }, null, 2),
        });
      }
      return out;
    }
    case "npm": {
      const registry = `${url}/`;
      const authLine = `//${registry.replace(/^https?:\/\//, "")}:_authToken=\${STASHYARD_API_KEY}`;
      const out: Snippet[] = [
        {
          title: "Use it for every package (.npmrc)",
          code: `registry=${registry}\n${authLine}\n`,
        },
        {
          title: "Or only for one scope (.npmrc)",
          code: `@example-org:registry=${registry}\n${authLine}\n`,
        },
        { title: "Install packages", code: "npm install" },
      ];
      if (rp.kind !== "remote") {
        out.push({ title: "Publish a package", code: `npm publish --registry ${registry}` });
      }
      return out;
    }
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
