// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
)

// The API calls the provider makes. Paths and methods are checked against api/openapi.yaml by TestPathsInSpec.

const (
	pathRepositories = "/api/v1/repositories"
	pathUsers        = "/api/v1/users"
	pathGroups       = "/api/v1/groups"
	pathPermissions  = "/api/v1/permissions"
	pathTokens       = "/api/v1/tokens"       //nolint:gosec // G101: a URL path, not a credential
	pathAdminTokens  = "/api/v1/admin/tokens" //nolint:gosec // G101: a URL path, not a credential
	pathWebhooks     = "/api/v1/webhooks"
	pathCITrust      = "/api/v1/ci-trust"
	pathExceptions   = "/api/v1/vulnerabilities/exceptions"
	pathSettings     = "/api/v1/system/settings"
	pathSystemInfo   = "/api/v1/system/info"
	pathFormats      = "/api/v1/formats"
	pathRepoWebhooks = "/webhooks"
	pathPassword     = "/password"
	pathRotate       = "/rotate"
	queryServiceAcct = "serviceAccount"
)

// Repositories

// ListRepositories returns the repositories the caller can read.
func (c *Client) ListRepositories(ctx context.Context) ([]apimodel.Repository, error) {
	var out struct {
		Repositories []apimodel.Repository `json:"repositories"`
	}
	err := c.Do(ctx, http.MethodGet, pathRepositories, nil, nil, &out)
	return out.Repositories, err
}

// GetRepository returns a repository.
func (c *Client) GetRepository(ctx context.Context, name string) (*apimodel.Repository, error) {
	var out apimodel.Repository
	return &out, c.Do(ctx, http.MethodGet, pathRepositories+"/"+Seg(name), nil, nil, &out)
}

// CreateRepository creates a repository.
func (c *Client) CreateRepository(ctx context.Context, in *apimodel.Repository) (*apimodel.Repository, error) {
	var out apimodel.Repository
	return &out, c.Do(ctx, http.MethodPost, pathRepositories, nil, in, &out)
}

// GetRepositoryDocument returns a repository as the server writes it, with fields the API models do not know.
// Numbers are json.Number, so that integers above 2^53 keep every digit.
func (c *Client) GetRepositoryDocument(ctx context.Context, name string) (map[string]any, error) {
	var raw json.RawMessage
	if err := c.Do(ctx, http.MethodGet, pathRepositories+"/"+Seg(name), nil, nil, &raw); err != nil {
		return nil, err
	}
	return DecodeDocument(raw)
}

// DecodeDocument decodes a JSON object with its numbers as json.Number, which encode back as they were.
func DecodeDocument(data []byte) (map[string]any, error) {
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("decoding the response: %w", err)
	}
	return out, nil
}

// UpdateRepository replaces a repository's settings. in is an apimodel.Repository, or a document of one (see
// GetRepositoryDocument).
func (c *Client) UpdateRepository(ctx context.Context, name string, in any) (*apimodel.Repository, error) {
	var out apimodel.Repository
	return &out, c.Do(ctx, http.MethodPut, pathRepositories+"/"+Seg(name), nil, in, &out)
}

// DeleteRepository deletes a repository and its artifacts.
func (c *Client) DeleteRepository(ctx context.Context, name string) error {
	return c.Do(ctx, http.MethodDelete, pathRepositories+"/"+Seg(name), nil, nil, nil)
}

// Users

// ListUsers returns the users and service accounts.
func (c *Client) ListUsers(ctx context.Context) ([]apimodel.User, error) {
	var out struct {
		Users []apimodel.User `json:"users"`
	}
	err := c.Do(ctx, http.MethodGet, pathUsers, nil, nil, &out)
	return out.Users, err
}

// GetUser returns a user or service account.
func (c *Client) GetUser(ctx context.Context, name string) (*apimodel.User, error) {
	var out apimodel.User
	return &out, c.Do(ctx, http.MethodGet, pathUsers+"/"+Seg(name), nil, nil, &out)
}

// CreateUser creates a local user or a service account.
func (c *Client) CreateUser(ctx context.Context, in *apimodel.PostApiV1UsersJSONBody) (*apimodel.User, error) {
	var out apimodel.User
	return &out, c.Do(ctx, http.MethodPost, pathUsers, nil, in, &out)
}

// UpdateUser changes a user's display name, email, admin flag or disabled flag.
func (c *Client) UpdateUser(ctx context.Context, name string, in *apimodel.PatchApiV1UsersNameJSONBody) (*apimodel.User, error) {
	var out apimodel.User
	return &out, c.Do(ctx, http.MethodPatch, pathUsers+"/"+Seg(name), nil, in, &out)
}

// SetPassword sets a local user's password. revokeKeys also deletes the user's API keys; it is always sent, as
// the server's default is to delete them.
func (c *Client) SetPassword(ctx context.Context, name, password string, revokeKeys bool) error {
	return c.Do(ctx, http.MethodPut, pathUsers+"/"+Seg(name)+pathPassword, nil,
		&apimodel.PutApiV1UsersNamePasswordJSONBody{Password: password, RevokeKeys: &revokeKeys}, nil)
}

// DeleteUser deletes a user and their keys.
func (c *Client) DeleteUser(ctx context.Context, name string) error {
	return c.Do(ctx, http.MethodDelete, pathUsers+"/"+Seg(name), nil, nil, nil)
}

// Groups

// ListGroups returns the groups.
func (c *Client) ListGroups(ctx context.Context) ([]apimodel.Group, error) {
	var out struct {
		Groups []apimodel.Group `json:"groups"`
	}
	err := c.Do(ctx, http.MethodGet, pathGroups, nil, nil, &out)
	return out.Groups, err
}

// GetGroup returns a group.
func (c *Client) GetGroup(ctx context.Context, name string) (*apimodel.Group, error) {
	var out apimodel.Group
	return &out, c.Do(ctx, http.MethodGet, pathGroups+"/"+Seg(name), nil, nil, &out)
}

// CreateGroup creates a group.
func (c *Client) CreateGroup(ctx context.Context, in *apimodel.Group) (*apimodel.Group, error) {
	var out apimodel.Group
	return &out, c.Do(ctx, http.MethodPost, pathGroups, nil, in, &out)
}

// UpdateGroup replaces a group.
func (c *Client) UpdateGroup(ctx context.Context, name string, in *apimodel.Group) (*apimodel.Group, error) {
	var out apimodel.Group
	return &out, c.Do(ctx, http.MethodPut, pathGroups+"/"+Seg(name), nil, in, &out)
}

// DeleteGroup deletes a group.
func (c *Client) DeleteGroup(ctx context.Context, name string) error {
	return c.Do(ctx, http.MethodDelete, pathGroups+"/"+Seg(name), nil, nil, nil)
}

// Permission targets

// GetPermission returns a permission target.
func (c *Client) GetPermission(ctx context.Context, name string) (*apimodel.PermissionTarget, error) {
	var out apimodel.PermissionTarget
	return &out, c.Do(ctx, http.MethodGet, pathPermissions+"/"+Seg(name), nil, nil, &out)
}

// CreatePermission creates a permission target.
func (c *Client) CreatePermission(ctx context.Context, in *apimodel.PermissionTarget) (*apimodel.PermissionTarget, error) {
	var out apimodel.PermissionTarget
	return &out, c.Do(ctx, http.MethodPost, pathPermissions, nil, in, &out)
}

// GetPermissionDocument returns a permission target as the server writes it, with fields the API models do not
// know (see GetRepositoryDocument).
func (c *Client) GetPermissionDocument(ctx context.Context, name string) (map[string]any, error) {
	var raw json.RawMessage
	if err := c.Do(ctx, http.MethodGet, pathPermissions+"/"+Seg(name), nil, nil, &raw); err != nil {
		return nil, err
	}
	return DecodeDocument(raw)
}

// UpdatePermission replaces a permission target. in is an apimodel.PermissionTarget, or a document of one (see
// GetPermissionDocument).
func (c *Client) UpdatePermission(ctx context.Context, name string, in any) (*apimodel.PermissionTarget, error) {
	var out apimodel.PermissionTarget
	return &out, c.Do(ctx, http.MethodPut, pathPermissions+"/"+Seg(name), nil, in, &out)
}

// DeletePermission deletes a permission target.
func (c *Client) DeletePermission(ctx context.Context, name string) error {
	return c.Do(ctx, http.MethodDelete, pathPermissions+"/"+Seg(name), nil, nil, nil)
}

// API keys

// CreatedToken is a new or rotated key with its secret.
type CreatedToken struct {
	apimodel.Token
	Secret string `json:"secret"`
}

// CreateToken creates an API key for the caller, or for in.ServiceAccount.
func (c *Client) CreateToken(ctx context.Context, in *apimodel.PostApiV1TokensJSONBody) (*CreatedToken, error) {
	var out CreatedToken
	return &out, c.Do(ctx, http.MethodPost, pathTokens, nil, in, &out)
}

// ListTokens lists the caller's keys, or a service account's when serviceAccount is set.
func (c *Client) ListTokens(ctx context.Context, serviceAccount string) ([]apimodel.Token, error) {
	var q url.Values
	if serviceAccount != "" {
		q = url.Values{queryServiceAcct: {serviceAccount}}
	}
	var out struct {
		Tokens []apimodel.Token `json:"tokens"`
	}
	err := c.Do(ctx, http.MethodGet, pathTokens, q, nil, &out)
	return out.Tokens, err
}

// ListAllTokens lists every key (admin).
func (c *Client) ListAllTokens(ctx context.Context) ([]apimodel.Token, error) {
	var out struct {
		Tokens []apimodel.Token `json:"tokens"`
	}
	err := c.Do(ctx, http.MethodGet, pathAdminTokens, nil, nil, &out)
	return out.Tokens, err
}

// RotateToken gives a key a new secret.
func (c *Client) RotateToken(ctx context.Context, id int64) (*CreatedToken, error) {
	var out CreatedToken
	return &out, c.Do(ctx, http.MethodPost, pathTokens+"/"+strconv.FormatInt(id, 10)+pathRotate, nil, nil, &out)
}

// RevokeToken revokes a key.
func (c *Client) RevokeToken(ctx context.Context, id int64) error {
	return c.Do(ctx, http.MethodDelete, pathTokens+"/"+strconv.FormatInt(id, 10), nil, nil, nil)
}

// Webhooks

func webhooksPath(repository string) string {
	if repository == "" {
		return pathWebhooks
	}
	return pathRepositories + "/" + Seg(repository) + pathRepoWebhooks
}

// GetWebhook returns a webhook, global (repository "") or of a repository.
func (c *Client) GetWebhook(ctx context.Context, repository string, id int64) (*apimodel.Webhook, error) {
	var out apimodel.Webhook
	return &out, c.Do(ctx, http.MethodGet, webhooksPath(repository)+"/"+strconv.FormatInt(id, 10), nil, nil, &out)
}

// CreateWebhook creates a webhook; the answer has the secret if one was generated.
func (c *Client) CreateWebhook(ctx context.Context, repository string, in *apimodel.WebhookInput) (*apimodel.CreatedWebhook, error) {
	var out apimodel.CreatedWebhook
	return &out, c.Do(ctx, http.MethodPost, webhooksPath(repository), nil, in, &out)
}

// UpdateWebhook replaces a webhook.
func (c *Client) UpdateWebhook(ctx context.Context, repository string, id int64, in *apimodel.WebhookInput) (*apimodel.Webhook, error) {
	var out apimodel.Webhook
	return &out, c.Do(ctx, http.MethodPut, webhooksPath(repository)+"/"+strconv.FormatInt(id, 10), nil, in, &out)
}

// DeleteWebhook deletes a webhook.
func (c *Client) DeleteWebhook(ctx context.Context, repository string, id int64) error {
	return c.Do(ctx, http.MethodDelete, webhooksPath(repository)+"/"+strconv.FormatInt(id, 10), nil, nil, nil)
}

// CI trust rules

// GetTrustRule returns a keyless CI trust rule.
func (c *Client) GetTrustRule(ctx context.Context, name string) (*apimodel.TrustRule, error) {
	var out apimodel.TrustRule
	return &out, c.Do(ctx, http.MethodGet, pathCITrust+"/"+Seg(name), nil, nil, &out)
}

// PutTrustRule creates or replaces a trust rule.
func (c *Client) PutTrustRule(ctx context.Context, name string, in *apimodel.TrustRule) (*apimodel.TrustRule, error) {
	var out apimodel.TrustRule
	return &out, c.Do(ctx, http.MethodPut, pathCITrust+"/"+Seg(name), nil, in, &out)
}

// DeleteTrustRule deletes a trust rule.
func (c *Client) DeleteTrustRule(ctx context.Context, name string) error {
	return c.Do(ctx, http.MethodDelete, pathCITrust+"/"+Seg(name), nil, nil, nil)
}

// Vulnerability exceptions

// GetException returns a vulnerability exception.
func (c *Client) GetException(ctx context.Context, id int64) (*apimodel.VulnException, error) {
	var out apimodel.VulnException
	return &out, c.Do(ctx, http.MethodGet, pathExceptions+"/"+strconv.FormatInt(id, 10), nil, nil, &out)
}

// CreateException creates a vulnerability exception.
func (c *Client) CreateException(ctx context.Context, in *apimodel.VulnException) (*apimodel.VulnException, error) {
	var out apimodel.VulnException
	return &out, c.Do(ctx, http.MethodPost, pathExceptions, nil, in, &out)
}

// DeleteException deletes a vulnerability exception.
func (c *Client) DeleteException(ctx context.Context, id int64) error {
	return c.Do(ctx, http.MethodDelete, pathExceptions+"/"+strconv.FormatInt(id, 10), nil, nil, nil)
}

// Settings

// ListSettings returns the run-time settings by key.
func (c *Client) ListSettings(ctx context.Context) (map[string]apimodel.Setting, error) {
	out := map[string]apimodel.Setting{}
	return out, c.Do(ctx, http.MethodGet, pathSettings, nil, nil, &out)
}

// PutSetting saves a setting.
func (c *Client) PutSetting(ctx context.Context, key string, value any) (*apimodel.Setting, error) {
	var out apimodel.Setting
	return &out, c.Do(ctx, http.MethodPut, pathSettings+"/"+Seg(key), nil, value, &out)
}

// ResetSetting returns a setting to its configured value.
func (c *Client) ResetSetting(ctx context.Context, key string) error {
	return c.Do(ctx, http.MethodDelete, pathSettings+"/"+Seg(key), nil, nil, nil)
}

// System

// SystemInfo is the answer of GET /api/v1/system/info.
type SystemInfo struct {
	Version       string   `json:"version"`
	Commit        string   `json:"commit"`
	Node          string   `json:"node"`
	SchemaVersion int64    `json:"schemaVersion"`
	Formats       []string `json:"formats"`
}

// GetSystemInfo returns the server's version and formats.
func (c *Client) GetSystemInfo(ctx context.Context) (*SystemInfo, error) {
	var out SystemInfo
	return &out, c.Do(ctx, http.MethodGet, pathSystemInfo, nil, nil, &out)
}

// Format is the part of a format descriptor the provider exposes.
type Format struct {
	Name       string   `json:"name"`
	Ecosystems []string `json:"ecosystems"`
	Features   []string `json:"features"`
	Upload     struct {
		Kind   string   `json:"kind"`
		Accept []string `json:"accept"`
	} `json:"upload"`
}

// GetFormat describes a package format.
func (c *Client) GetFormat(ctx context.Context, name string) (*Format, error) {
	var out Format
	return &out, c.Do(ctx, http.MethodGet, pathFormats+"/"+Seg(name), nil, nil, &out)
}
