// SPDX-License-Identifier: Apache-2.0

package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/webhook"
)

// Webhooks (docs/how-to/webhooks.md): global ones are for administrators; a repository's are for those who may
// manage it. Secrets are write-only: no response carries one.
func (a *api) registerWebhooks(mux *http.ServeMux) {
	if a.Webhooks == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/webhooks", a.listWebhooks)
	mux.HandleFunc("POST /api/v1/webhooks", a.createWebhook)
	mux.HandleFunc("GET /api/v1/webhooks/{id}", a.getWebhook)
	mux.HandleFunc("PUT /api/v1/webhooks/{id}", a.updateWebhook)
	mux.HandleFunc("DELETE /api/v1/webhooks/{id}", a.deleteWebhook)
	mux.HandleFunc("GET /api/v1/webhooks/{id}/deliveries", a.webhookDeliveries)
	mux.HandleFunc("POST /api/v1/webhooks/{id}/deliveries/{delivery}/redeliver", a.redeliverWebhook)
	mux.HandleFunc("GET /api/v1/repositories/{name}/webhooks", a.listWebhooks)
	mux.HandleFunc("POST /api/v1/repositories/{name}/webhooks", a.createWebhook)
	mux.HandleFunc("GET /api/v1/repositories/{name}/webhooks/{id}", a.getWebhook)
	mux.HandleFunc("PUT /api/v1/repositories/{name}/webhooks/{id}", a.updateWebhook)
	mux.HandleFunc("DELETE /api/v1/repositories/{name}/webhooks/{id}", a.deleteWebhook)
	mux.HandleFunc("GET /api/v1/repositories/{name}/webhooks/{id}/deliveries", a.webhookDeliveries)
	mux.HandleFunc("POST /api/v1/repositories/{name}/webhooks/{id}/deliveries/{delivery}/redeliver", a.redeliverWebhook)
}

// webhookScope authorizes the request and returns the webhooks it may see: a repository's (repository routes,
// for those who may manage it), or every webhook (the global routes, for administrators). target names the scope
// in the audit log.
func (a *api) webhookScope(w http.ResponseWriter, r *http.Request) (sc webhook.Scope, target string, ok bool) {
	if r.PathValue("name") == "" {
		if !a.admin(w, r) {
			return sc, "", false
		}
		return webhook.Scope{All: true}, "", true
	}
	rp, _, ok := a.managedRepo(w, r)
	if !ok {
		return sc, "", false
	}
	return webhook.Scope{RepositoryID: rp.ID}, rp.Name, true
}

func pathInt(r *http.Request, name string) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id < 1 {
		return 0, fmt.Errorf("%w: invalid %s", httpx.ErrNotFound, name)
	}
	return id, nil
}

type webhookList struct {
	Webhooks []*webhook.Webhook `json:"webhooks"`
}

func (a *api) listWebhooks(w http.ResponseWriter, r *http.Request) {
	sc, _, ok := a.webhookScope(w, r)
	if !ok {
		return
	}
	list, err := a.Webhooks.List(r.Context(), sc)
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, webhookList{Webhooks: list})
}

// auditURL is what the audit log keeps of a webhook URL: its scheme and host. The path or query may hold a token.
func auditURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func (a *api) createWebhook(w http.ResponseWriter, r *http.Request) {
	sc, _, ok := a.webhookScope(w, r)
	if !ok {
		return
	}
	var in webhook.Input
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	p, err := a.Auth.Principal(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	// POST /api/v1/webhooks creates a global webhook; a repository's route, one of that repository.
	hook, generated, err := a.Webhooks.Create(r.Context(), sc.RepositoryID, in, p.Name())
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "webhook.create", webhookTarget(hook.Repository, hook.ID), map[string]any{"url": auditURL(hook.URL),
		"events": hook.Events, "enabled": hook.Enabled, "secretGenerated": generated != ""})
	httpx.JSON(w, http.StatusCreated, createdWebhook{Webhook: hook, Secret: generated})
}

// createdWebhook is a new webhook, with its secret when Stashyard generated it: the only time it is returned.
type createdWebhook struct {
	*webhook.Webhook
	Secret string `json:"secret,omitempty"`
}

// webhookTarget names a webhook in the audit log: "webhook/<id>", after its repository's name if it has one.
func webhookTarget(repository string, id int64) string {
	t := "webhook/" + strconv.FormatInt(id, 10)
	if repository != "" {
		t = repository + "/" + t
	}
	return t
}

func (a *api) getWebhook(w http.ResponseWriter, r *http.Request) {
	sc, _, ok := a.webhookScope(w, r)
	if !ok {
		return
	}
	id, err := pathInt(r, "id")
	if err == nil {
		var hook *webhook.Webhook
		if hook, err = a.Webhooks.Get(r.Context(), sc, id); err == nil {
			httpx.JSON(w, http.StatusOK, hook)
			return
		}
	}
	a.fail(w, err)
}

func (a *api) updateWebhook(w http.ResponseWriter, r *http.Request) {
	sc, _, ok := a.webhookScope(w, r)
	if !ok {
		return
	}
	id, err := pathInt(r, "id")
	if err != nil {
		a.fail(w, err)
		return
	}
	var in webhook.Input
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	hook, err := a.Webhooks.Update(r.Context(), sc, id, in)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "webhook.update", webhookTarget(hook.Repository, hook.ID), map[string]any{"url": auditURL(hook.URL),
		"events": hook.Events, "enabled": hook.Enabled, "secretChanged": in.Secret != ""})
	httpx.JSON(w, http.StatusOK, hook)
}

func (a *api) deleteWebhook(w http.ResponseWriter, r *http.Request) {
	sc, target, ok := a.webhookScope(w, r)
	if !ok {
		return
	}
	id, err := pathInt(r, "id")
	if err == nil {
		err = a.Webhooks.Delete(r.Context(), sc, id)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "webhook.delete", webhookTarget(target, id), nil)
	w.WriteHeader(http.StatusNoContent)
}

type deliveryList struct {
	Deliveries []*webhook.Delivery `json:"deliveries"`
}

func (a *api) webhookDeliveries(w http.ResponseWriter, r *http.Request) {
	sc, _, ok := a.webhookScope(w, r)
	if !ok {
		return
	}
	id, err := pathInt(r, "id")
	if err != nil {
		a.fail(w, err)
		return
	}
	limit, err := queryInt(r, "limit", 50, 500)
	if err != nil {
		a.fail(w, err)
		return
	}
	var before int64
	if v := r.URL.Query().Get("before"); v != "" {
		if before, err = strconv.ParseInt(v, 10, 64); err != nil || before < 1 {
			a.fail(w, fmt.Errorf("%w: before must be a delivery id", httpx.ErrBadRequest))
			return
		}
	}
	if _, err := a.Webhooks.Get(r.Context(), sc, id); err != nil {
		a.fail(w, err)
		return
	}
	list, err := a.Webhooks.Deliveries(r.Context(), id, limit, before)
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, deliveryList{Deliveries: list})
}

type redeliverResponse struct {
	// ID is the new delivery's id in the delivery log.
	ID int64 `json:"id"`
}

func (a *api) redeliverWebhook(w http.ResponseWriter, r *http.Request) {
	sc, target, ok := a.webhookScope(w, r)
	if !ok {
		return
	}
	id, err := pathInt(r, "id")
	if err != nil {
		a.fail(w, err)
		return
	}
	delivery, err := pathInt(r, "delivery")
	if err != nil {
		a.fail(w, err)
		return
	}
	if _, err := a.Webhooks.Get(r.Context(), sc, id); err != nil {
		a.fail(w, err)
		return
	}
	newID, err := a.Webhooks.Redeliver(r.Context(), id, delivery)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "webhook.redeliver", webhookTarget(target, id), map[string]any{"delivery": delivery, "redelivery": newID})
	httpx.JSON(w, http.StatusAccepted, redeliverResponse{ID: newID})
}
