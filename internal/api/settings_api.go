// SPDX-License-Identifier: Apache-2.0

package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/settings"
)

// Server-wide settings an admin can change at run time (requirements §7.1, §8). Each change is audited with the
// value before and after.
func (a *api) registerSettings(mux *http.ServeMux) {
	if a.Settings == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/system/settings", a.listSettings)
	mux.HandleFunc("PUT /api/v1/system/settings/{key}", a.putSetting)
	mux.HandleFunc("DELETE /api/v1/system/settings/{key}", a.resetSetting)
}

func (a *api) settingErr(err error) error {
	switch {
	case errors.Is(err, settings.ErrUnknown):
		return fmt.Errorf("%w: %w", httpx.ErrNotFound, err)
	case errors.Is(err, settings.ErrInvalid):
		return fmt.Errorf("%w: %w", httpx.ErrBadRequest, err)
	}
	return err
}

func (a *api) listSettings(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	out := map[string]*settings.Value{}
	for _, k := range settings.Keys {
		v, err := a.Settings.Get(k)
		if err != nil {
			a.fail(w, err)
			return
		}
		out[k] = v
	}
	httpx.JSON(w, http.StatusOK, out)
}

func (a *api) putSetting(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	key := r.PathValue("key")
	before, err := a.Settings.Get(key)
	if err != nil {
		a.fail(w, a.settingErr(err))
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		a.fail(w, fmt.Errorf("%w: %w", httpx.ErrBadRequest, err))
		return
	}
	value, err := settings.Decode(key, raw)
	if err != nil {
		a.fail(w, a.settingErr(err))
		return
	}
	p, _ := a.Auth.Principal(r)
	changed, err := a.Settings.Put(r.Context(), key, value, p.Name())
	if err != nil {
		a.fail(w, err)
		return
	}
	after, _ := a.Settings.Get(key)
	if changed {
		a.audit(r, "settings.update", key, map[string]any{"before": before.Value, "after": after.Value})
	}
	httpx.JSON(w, http.StatusOK, after)
}

func (a *api) resetSetting(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	key := r.PathValue("key")
	before, err := a.Settings.Get(key)
	if err != nil {
		a.fail(w, a.settingErr(err))
		return
	}
	deleted, err := a.Settings.Reset(r.Context(), key)
	if err != nil {
		a.fail(w, err)
		return
	}
	after, _ := a.Settings.Get(key)
	if deleted {
		a.audit(r, "settings.reset", key, map[string]any{"before": before.Value, "after": after.Value})
	}
	httpx.JSON(w, http.StatusOK, after)
}
