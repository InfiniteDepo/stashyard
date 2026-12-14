// SPDX-License-Identifier: Apache-2.0

package api

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/replication"
)

// Replication administration (docs/replication.md): the peer sites that replicate this site's repositories, their
// replication keys, and the state of the feed. Admins only. Peers themselves call /api/replication/v1 with a key.
func (a *api) registerReplication(mux *http.ServeMux) {
	if a.Replication == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/replication/status", a.replicationStatus)
	mux.HandleFunc("GET /api/v1/replication/peers", a.listReplicationPeers)
	mux.HandleFunc("POST /api/v1/replication/peers", a.createReplicationPeer)
	mux.HandleFunc("GET /api/v1/replication/peers/{name}", a.getReplicationPeer)
	mux.HandleFunc("PUT /api/v1/replication/peers/{name}", a.putReplicationPeer)
	mux.HandleFunc("DELETE /api/v1/replication/peers/{name}", a.deleteReplicationPeer)
	mux.HandleFunc("POST /api/v1/replication/peers/{name}/link-key", a.replicationLinkKey)
	mux.HandleFunc("POST /api/v1/replication/peers/{name}/link-key/finish", a.finishReplicationLinkKey)
	mux.HandleFunc("GET /api/v1/replication/replicas", a.listReplicas)
	mux.HandleFunc("GET /api/v1/replication/replicas/{name}", a.getReplica)
	mux.HandleFunc("POST /api/v1/replication/replicas/{name}/{action}", a.replicaAction)
	mux.HandleFunc("POST /api/v1/replication/replicas/{name}/promote", a.promoteReplica)
	mux.HandleFunc("GET /api/v1/replication/homes", a.listReplicationHomes)
	mux.HandleFunc("GET /api/v1/replication/homes/{name}", a.getReplicationHome)
	mux.HandleFunc("POST /api/v1/replication/homes/{name}/fence", a.fenceHome)
	mux.HandleFunc("POST /api/v1/replication/homes/{name}/unfence", a.unfenceHome)
	mux.HandleFunc("POST /api/v1/replication/homes/{name}/demote", a.demoteHome)
	mux.HandleFunc("GET /api/v1/replication/divergence", a.listDivergence)
	mux.HandleFunc("GET /api/v1/replication/divergence/{id}", a.getDivergence)
	mux.HandleFunc("POST /api/v1/replication/divergence/{id}/resolve", a.resolveDivergence)
	mux.HandleFunc("GET /api/v1/replication/peers/{name}/keys", a.listReplicationKeys)
	mux.HandleFunc("POST /api/v1/replication/peers/{name}/keys", a.createReplicationKey)
	mux.HandleFunc("DELETE /api/v1/replication/peers/{name}/keys/{id}", a.deleteReplicationKey)
}

// ReplicationStatus is the state of this site's replication feed, its peers, and the repositories it replicates.
type ReplicationStatus struct {
	Protocol int                   `json:"protocol"`
	Feed     replication.FeedStats `json:"feed"`
	Peers    []*replication.Peer   `json:"peers"`
	// Pulling says the puller runs on the node that answered (it runs on one node at a time).
	Pulling  bool                         `json:"pulling"`
	Replicas []*replication.ReplicaStatus `json:"replicas"`
	// Homes are the repositories whose home is this site that replicate, are fenced, or were promoted here.
	Homes []*replication.HomeStatus `json:"homes"`
}

func (a *api) replicationStatus(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	st, err := a.Replication.Stats(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	peers, err := a.Replication.Peers(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	for i, p := range peers {
		if peers[i], err = a.Replication.Peer(r.Context(), p.Name); err != nil {
			a.fail(w, err)
			return
		}
	}
	replicas, err := a.Replication.Replicas(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	homes, err := a.Replication.Homes(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, ReplicationStatus{Protocol: replication.Protocol, Feed: st, Peers: peers,
		Pulling: a.Replication.Pulling(), Replicas: replicas, Homes: homes})
}

type replicationPeerList struct {
	Peers []*replication.Peer `json:"peers"`
}

func (a *api) listReplicationPeers(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	ps, err := a.Replication.Peers(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, replicationPeerList{Peers: ps})
}

func (a *api) createReplicationPeer(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var in replication.PeerInput
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	p, err := a.Replication.CreatePeer(r.Context(), in, a.Auth.Actor(r))
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "replication.peer.create", p.Name, map[string]any{"description": p.Description, "url": p.URL})
	if p.HasLinkKey {
		a.audit(r, "replication.link_key.create", p.Name, map[string]any{"made": p.LinkKey != ""})
	}
	httpx.JSON(w, http.StatusCreated, p)
}

// putReplicationPeer creates the peer or replaces its description and connection (replication.PutPeer).
func (a *api) putReplicationPeer(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var in replication.PeerInput
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	if in.Name != "" && in.Name != r.PathValue("name") {
		a.fail(w, fmt.Errorf("%w: the name in the body differs from the path", httpx.ErrBadRequest))
		return
	}
	in.Name = r.PathValue("name")
	before, _ := a.Replication.Peer(r.Context(), in.Name)
	p, created, err := a.Replication.PutPeer(r.Context(), in, a.Auth.Actor(r), true)
	if err != nil {
		a.fail(w, err)
		return
	}
	details := map[string]any{"description": p.Description, "url": p.URL, "certSha256": p.CertSHA256,
		"keyChanged": in.Key != ""}
	status := http.StatusOK
	if created {
		a.audit(r, "replication.peer.create", p.Name, details)
		status = http.StatusCreated
	} else {
		a.audit(r, "replication.peer.update", p.Name, details)
	}
	auditLinkKeyChange(a, r, before, p)
	httpx.JSON(w, status, p)
}

// auditLinkKeyChange audits a change of a peer's link keys between before (nil: created) and after.
func auditLinkKeyChange(a *api, r *http.Request, before, after *replication.Peer) {
	switch {
	case (before == nil || !before.HasLinkKey) && after.HasLinkKey:
		a.audit(r, "replication.link_key.create", after.Name, map[string]any{"made": after.LinkKey != ""})
	case before != nil && !before.LinkKeyRotating && after.LinkKeyRotating:
		a.audit(r, "replication.link_key.rotate", after.Name, map[string]any{"made": after.LinkKey != ""})
	}
}

// LinkKeyInput enters a link key another site showed; without one, this site makes a new link key.
type LinkKeyInput struct {
	LinkKey string `json:"linkKey,omitempty"`
}

// LinkKeyResult is a peer after a change of its link keys. LinkKey is a key this site made, shown only here; Change
// is set (the key is the peer's link key), next (its next one: a rotation), or unchanged.
type LinkKeyResult struct {
	Peer    *replication.Peer `json:"peer"`
	Change  string            `json:"change"`
	LinkKey string            `json:"linkKey,omitempty"`
}

// replicationLinkKey makes a link key for a peer (to show once and enter at the other site), or stores one the other
// site showed: the peer's link key if it has none, else its next one (a rotation, finished with .../finish).
func (a *api) replicationLinkKey(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var in LinkKeyInput
	if r.ContentLength != 0 {
		if err := decode(r, &in); err != nil {
			a.fail(w, err)
			return
		}
	}
	name := r.PathValue("name")
	var (
		res LinkKeyResult
		err error
	)
	if in.LinkKey == "" {
		res.LinkKey, res.Change, res.Peer, err = a.Replication.RotateLinkKey(r.Context(), name)
	} else {
		res.Change, res.Peer, err = a.Replication.SetLinkKey(r.Context(), name, in.LinkKey)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	switch res.Change {
	case replication.LinkKeySet:
		a.audit(r, "replication.link_key.create", name, map[string]any{"made": res.LinkKey != ""})
	case replication.LinkKeyNext:
		a.audit(r, "replication.link_key.rotate", name, map[string]any{"made": res.LinkKey != ""})
	}
	httpx.JSON(w, http.StatusOK, res)
}

// finishReplicationLinkKey ends a rotation: the peer's next link key becomes its link key.
func (a *api) finishReplicationLinkKey(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	p, err := a.Replication.FinishLinkKey(r.Context(), r.PathValue("name"))
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "replication.link_key.finish", p.Name, nil)
	httpx.JSON(w, http.StatusOK, LinkKeyResult{Peer: p, Change: replication.LinkKeyFinished})
}

type replicaList struct {
	Replicas []*replication.ReplicaStatus `json:"replicas"`
}

func (a *api) listReplicas(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	rs, err := a.Replication.Replicas(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, replicaList{Replicas: rs})
}

func (a *api) getReplica(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	st, err := a.Replication.Replica(r.Context(), r.PathValue("name"))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, st)
}

// replicaAction resyncs, retries, pauses or resumes a replica (replication.Service.Act audits it).
func (a *api) replicaAction(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	st, err := a.Replication.Act(r.Context(), r.PathValue("name"), r.PathValue("action"), a.Auth.Actor(r),
		a.Auth.ClientIP(r))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, st)
}

func (a *api) getReplicationPeer(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	p, err := a.Replication.Peer(r.Context(), r.PathValue("name"))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, p)
}

func (a *api) deleteReplicationPeer(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	name := r.PathValue("name")
	if err := a.Replication.DeletePeer(r.Context(), name); err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "replication.peer.delete", name, nil)
	w.WriteHeader(http.StatusNoContent)
}

type replicationKeyList struct {
	Keys []*replication.Key `json:"keys"`
}

func (a *api) listReplicationKeys(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	ks, err := a.Replication.Keys(r.Context(), r.PathValue("name"))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, replicationKeyList{Keys: ks})
}

// CreatedReplicationKey is a new replication key with its secret, which is shown only once.
type CreatedReplicationKey struct {
	*replication.Key
	Secret string `json:"secret"`
}

func (a *api) createReplicationKey(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var in replication.KeyInput
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	secret, k, err := a.Replication.CreateKey(r.Context(), r.PathValue("name"), in, a.Auth.Actor(r))
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "replication.key.create", k.Peer, map[string]any{"id": k.ID, "name": k.Name, "expiresAt": k.ExpiresAt})
	httpx.JSON(w, http.StatusCreated, CreatedReplicationKey{Key: k, Secret: secret})
}

func (a *api) deleteReplicationKey(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		a.fail(w, fmt.Errorf("%w key", replication.ErrNotFound))
		return
	}
	k, err := a.Replication.DeleteKey(r.Context(), r.PathValue("name"), id)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "replication.key.revoke", k.Peer, map[string]any{"id": k.ID, "name": k.Name})
	w.WriteHeader(http.StatusNoContent)
}

// promoteReplica makes a replica the home of its repository (replication.Service.Promote audits it).
func (a *api) promoteReplica(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var in replication.PromoteInput
	if r.ContentLength != 0 {
		if err := decode(r, &in); err != nil {
			a.fail(w, err)
			return
		}
	}
	res, err := a.Replication.Promote(r.Context(), r.PathValue("name"), in, a.Auth.Actor(r), a.Auth.ClientIP(r))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, res)
}

type replicationHomeList struct {
	Homes []*replication.HomeStatus `json:"homes"`
}

func (a *api) listReplicationHomes(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	hs, err := a.Replication.Homes(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, replicationHomeList{Homes: hs})
}

func (a *api) getReplicationHome(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	h, err := a.Replication.Home(r.Context(), r.PathValue("name"))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, h)
}

// fenceHome makes a repository whose home is this site read-only for a promotion elsewhere (audited by the service).
func (a *api) fenceHome(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	h, err := a.Replication.Fence(r.Context(), r.PathValue("name"), a.Auth.Actor(r), a.Auth.ClientIP(r))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, h)
}

// UnfenceInput confirms unfencing a repository.
type UnfenceInput struct {
	// Force confirms that no replica was promoted in the repository's place.
	Force bool `json:"force"`
}

func (a *api) unfenceHome(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var in UnfenceInput
	if r.ContentLength != 0 {
		if err := decode(r, &in); err != nil {
			a.fail(w, err)
			return
		}
	}
	h, err := a.Replication.Unfence(r.Context(), r.PathValue("name"), in.Force, a.Auth.Actor(r), a.Auth.ClientIP(r))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, h)
}

// demoteHome makes a repository whose home is this site a replica of the site promoted in its place.
func (a *api) demoteHome(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var in replication.DemoteInput
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	res, err := a.Replication.Demote(r.Context(), r.PathValue("name"), in, a.Auth.Actor(r), a.Auth.ClientIP(r))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, res)
}

type divergenceList struct {
	Entries []*replication.DivergenceEntry `json:"entries"`
}

func (a *api) listDivergence(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	q := r.URL.Query()
	in := replication.DivergenceQuery{Repository: q.Get("repository"), Status: q.Get("status"), Reason: q.Get("reason")}
	var err error
	if v := q.Get("after"); v != "" {
		if in.After, err = strconv.ParseInt(v, 10, 64); err != nil {
			a.fail(w, fmt.Errorf("%w: after must be an entry id", httpx.ErrBadRequest))
			return
		}
	}
	if v := q.Get("limit"); v != "" {
		if in.Limit, err = strconv.Atoi(v); err != nil || in.Limit < 1 {
			a.fail(w, fmt.Errorf("%w: limit must be a positive number", httpx.ErrBadRequest))
			return
		}
	}
	es, err := a.Replication.ListDivergence(r.Context(), in)
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, divergenceList{Entries: es})
}

func divergenceID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w divergence entry", replication.ErrNotFound)
	}
	return id, nil
}

func (a *api) getDivergence(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	id, err := divergenceID(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	e, err := a.Replication.GetDivergence(r.Context(), id)
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, e)
}

// ResolveInput resolves a divergence entry: home (take the home's version), replica (keep the replica's), discard.
type ResolveInput struct {
	Resolution string `json:"resolution"`
}

func (a *api) resolveDivergence(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	id, err := divergenceID(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	var in ResolveInput
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	e, err := a.Replication.ResolveDivergence(r.Context(), id, in.Resolution, a.Auth.Actor(r), a.Auth.ClientIP(r))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, e)
}
