---
title: "Send repository events to webhooks"
description: "Send signed Stashyard webhooks for uploads, deletes, blocked downloads, releases and account events, delivered via an outbox with retries and a delivery log."
---
# Send repository events to webhooks

Webhooks tell scripts and other systems what happens in Stashyard: a file uploaded, overwritten or deleted, a
download blocked by the vulnerability gate, a release created, a user disabled. Each event is sent as a signed JSON
`POST`. The reference, with every event, header and guarantee, is [Webhooks](../configuration.md#webhooks); this page
walks through a setup.

## 1. Choose a secret

The secret signs every delivery; your receiver checks the signature with it. Use 16-256 random characters:

```sh
SECRET=$(openssl rand -hex 32)
```

Stashyard stores it encrypted (it needs `secrets.key`) and never shows it again. You can also leave `secret` out
when creating the webhook: Stashyard then generates one and returns it in the response, once. Changing the
webhook's URL later needs a new secret in the same update.

## 2. Create the webhook

For one repository (you need to be allowed to manage it):

```sh
curl -H "Authorization: Bearer $TOKEN" -X POST https://registry.example.org/api/v1/repositories/releases/webhooks -d '{
  "url": "https://ci.example.org/hooks/stashyard",
  "events": ["artifact.uploaded", "artifact.overwritten", "artifact.deleted"],
  "description": "start the release pipeline",
  "secret": "'"$SECRET"'"}'
```

For every repository, and for `user.disabled`, create a global webhook as an administrator:

```sh
curl -H "Authorization: Bearer $TOKEN" -X POST https://registry.example.org/api/v1/webhooks -d '{
  "url": "https://siem.example.org/stashyard", "events": ["*"], "secret": "'"$SECRET"'"}'
```

The URL must be `https` on a public address. If the receiver is on an internal network, an administrator lists
that network in `webhooks.allowedNetworks` for global webhooks (for example
`STASHYARD_WEBHOOK_ALLOWED_NETWORKS=10.20.0.0/16`) or in `webhooks.repositoryAllowedNetworks` for repository
webhooks; loopback, link-local and private addresses are refused otherwise, also when a host name resolves to
one. Inside an allowed network, `http://` is accepted too. Redirects are not followed, so give the final URL.

## 3. Verify deliveries in the receiver

Each request carries `X-Stashyard-Timestamp`, `X-Stashyard-Delivery` and `X-Stashyard-Signature-256`. Recompute the
HMAC-SHA256 of `<timestamp>.<delivery id>.<raw body>` with the secret, compare it in constant time, refuse old
timestamps, and drop delivery ids you have already handled (a delivery can arrive more than once). For example, in
Python:

```python
import hashlib, hmac, time

def verify(secret: bytes, headers, body: bytes, seen: set) -> bool:
    ts = headers["X-Stashyard-Timestamp"]
    delivery = headers["X-Stashyard-Delivery"]
    if abs(time.time() - int(ts)) > 300:
        return False  # too old: a replay
    signed = ts.encode() + b"." + delivery.encode() + b"." + body
    want = "sha256=" + hmac.new(secret, signed, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want, headers["X-Stashyard-Signature-256"]):
        return False
    if delivery in seen:
        return False  # already handled: answer 2xx and do nothing
    seen.add(delivery)
    return True
```

In Go:

```go
func verify(secret []byte, h http.Header, body []byte) bool {
	ts, err := strconv.ParseInt(h.Get("X-Stashyard-Timestamp"), 10, 64)
	if err != nil || time.Since(time.Unix(ts, 0)).Abs() > 5*time.Minute {
		return false
	}
	m := hmac.New(sha256.New, secret)
	fmt.Fprintf(m, "%d.%s.", ts, h.Get("X-Stashyard-Delivery"))
	m.Write(body)
	want := "sha256=" + hex.EncodeToString(m.Sum(nil))
	return hmac.Equal([]byte(want), []byte(h.Get("X-Stashyard-Signature-256")))
}
```

Answer with any 2xx status within `webhooks.timeout` (10 seconds by default), and do slow work afterwards: anything
else is retried with backoff, up to `webhooks.maxAttempts`. An upload then arrives as:

```json
{
  "id": "0b6f3c0e-5d0a-4f43-9d1b-6f1f3c2a7e10",
  "event": "artifact.uploaded",
  "occurredAt": "2026-12-13T10:15:00.123456Z",
  "repository": "releases",
  "data": {"path": "app/1.2.0/app.tar.gz", "digest": "sha256:...", "size": 1048576,
           "contentType": "application/gzip", "uploadedBy": "ci-bot"}
}
```

Changes of one file arrive in order. Use `id` (the event id) to match one event across webhooks or redeliveries.

## 4. Watch the delivery log, and redeliver

```sh
curl -H "Authorization: Bearer $TOKEN" https://registry.example.org/api/v1/repositories/releases/webhooks/1/deliveries
```

Each entry shows the state (`pending`, `running`, `succeeded`, `failed`), the attempts, the receiver's last status
and how long it took, and the last error. After fixing a receiver, send a finished delivery again:

```sh
curl -H "Authorization: Bearer $TOKEN" -X POST \
  https://registry.example.org/api/v1/repositories/releases/webhooks/1/deliveries/42/redeliver
```

A redelivery is a new delivery (a new `X-Stashyard-Delivery`) with the same payload and event id. Pause a webhook
with `"enabled": false` in an update: its deliveries wait until it is enabled again.

## In the web portal

The same steps work in the [web portal](../portal.md). A repository's **Webhooks** tab, which those who may manage
the repository see, lists its webhooks with their last delivery; administrators manage global webhooks under
**System → Webhooks**. **Add webhook** takes the URL, the events and an optional secret: left empty, Stashyard
generates one and shows it once, in a dialog with a copy button, and the portal forgets it when the dialog closes.
When an edit changes the URL, the form asks for a new secret (**Generate a secret** fills one in; give it to the
receiver before saving). The server's checks, such as an address that is not allowed or `http://` outside the
allowed networks, are shown on the field they are about. **Deliveries** opens a webhook's delivery log, newest first
and paged, with **Redeliver** on finished deliveries.

For alerts, `stashyard_webhook_deliveries_total{result="failed"}` counts deliveries that ran out of attempts and
`stashyard_webhook_lag_seconds` is the age of the oldest pending one ([Observability](../observability.md)).
