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
	mux.HandleFunc("DELETE /api/v1/replication/peers/{name}", a.deleteReplicationPeer)
	mux.HandleFunc("GET /api/v1/replication/peers/{name}/keys", a.listReplicationKeys)
	mux.HandleFunc("POST /api/v1/replication/peers/{name}/keys", a.createReplicationKey)
	mux.HandleFunc("DELETE /api/v1/replication/peers/{name}/keys/{id}", a.deleteReplicationKey)
}

// ReplicationStatus is the state of this site's replication feed and its peers.
type ReplicationStatus struct {
	Protocol int                   `json:"protocol"`
	Feed     replication.FeedStats `json:"feed"`
	Peers    []*replication.Peer   `json:"peers"`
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
	httpx.JSON(w, http.StatusOK, ReplicationStatus{Protocol: replication.Protocol, Feed: st, Peers: peers})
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
	a.audit(r, "replication.peer.create", p.Name, map[string]any{"description": p.Description})
	httpx.JSON(w, http.StatusCreated, p)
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
