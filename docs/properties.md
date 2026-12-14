---
title: "Artifact properties"
description: "Key/value properties on Stashyard artifacts, such as qa=passed or build.number=42: set them with their own permission, search by them and declare them as code."
---
# Artifact properties

Properties are key/value labels on an artifact, such as `qa=passed`, `build.number=42` or `release.channel=stable`.
Use them to record what happened to an artifact after it was uploaded (a test result, an approval, the build that
made it) and to find artifacts by those labels.

## Who can set them

Setting properties needs the `annotate` action on the artifact's path, or `manage`, which implies it. `deploy` does
not grant it, so a build job can be allowed to upload while a separate QA job alone may mark artifacts as tested:

```yaml
permissions:
  - name: libs
    repositories: [libs-release]
    grants:
      - {group: developers, actions: [read]}
      - {user: ci-publisher, actions: [read, deploy]}
      - {user: qa-bot, actions: [read, annotate]}
```

Anyone who may read an artifact sees its properties. An API key scoped to read-only cannot set them.

## Limits

- At most 64 properties per artifact.
- Keys are 1-128 characters of letters, digits, `.`, `_`, `:` and `-`, starting with a letter or digit. Keys are
  case-sensitive.
- Values are text of at most 1024 bytes, without control characters. An empty value is allowed.

## Lifecycle

Properties belong to the artifact's content. Uploading the same bytes again keeps them; an overwrite with
different content drops them, so a label such as `qa=passed` never describes bytes it was not given for. Deleting an
artifact deletes its properties, and restoring it from the trash does not bring them back.

Properties are stored on the artifact in a local or remote repository. A virtual repository shows the properties of
the member's copy it serves; set them in that member.

## REST API

```sh
# Replace every property of an artifact
curl -X PUT -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  "https://registry.example.org/api/v1/repositories/libs-release/properties?path=app/1.0/app.jar" \
  -d '{"properties": {"qa": "passed", "build.number": "42"}}'

# Set some and remove others, keeping the rest
curl -X PATCH -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  "https://registry.example.org/api/v1/repositories/libs-release/properties?path=app/1.0/app.jar" \
  -d '{"set": {"release.channel": "stable"}, "remove": ["build.number"]}'

# Read them with the artifact
curl -H "Authorization: Bearer $KEY" \
  "https://registry.example.org/api/v1/repositories/libs-release/artifact?path=app/1.0/app.jar"

# Every artifact of a repository that has properties, by path (?after= pages through them)
curl -H "Authorization: Bearer $KEY" "https://registry.example.org/api/v1/repositories/libs-release/properties"
```

Both changes answer with the artifact and its properties. A change is recorded in the audit log as
`artifact.properties`, with the keys set (and their new values) and the keys removed; a request that changes
nothing is not recorded.

## Search

`GET /api/v1/search` takes `property=key=value` (that value) or `property=key` (any value), repeated up to 16
times; an artifact must have all of them. It combines with `q` (text in the path or package URL), which becomes
optional when a property filter is given:

```sh
curl -H "Authorization: Bearer $KEY" \
  "https://registry.example.org/api/v1/search?property=qa%3Dpassed&property=release.channel&q=app"
```

In the portal, the Artifact page lists the properties, and users who may annotate edit them there. Each value links
to a search for artifacts with the same property, and the Search page has a Property field.

## Export and import

`stashyard admin export` writes the properties of every artifact that has some, in an `artifactProperties` section
(leave it out with `-only`). Applying the document replaces the properties of the listed artifacts that exist on
the server, and lists the others as `skipped` in the result, so an export applies to a server that holds only some
of the artifacts ([configuration as code](config-as-code.md)).
