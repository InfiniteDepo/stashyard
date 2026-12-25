// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
	"github.com/infinitedepo/stashyard/terraform/provider/internal/client"
)

// Acceptance tests: TF_ACC=1 against a running server (scripts/acc.sh starts one with test/docker-compose.yml), with
// STASHYARD_URL, STASHYARD_USERNAME and STASHYARD_PASSWORD of an admin. Each resource is created, changed,
// imported and destroyed; after every apply the framework also checks that a new plan is empty. They run one at a
// time (settings and key policies are server-wide).

var protoV6Providers = map[string]func() (tfprotov6.ProviderServer, error){
	"stashyard": providerserver.NewProtocol6WithError(New("test")()),
}

func preCheck(t *testing.T) {
	t.Helper()
	for _, v := range []string{EnvURL, EnvUsername, EnvPassword} {
		if os.Getenv(v) == "" {
			t.Fatalf("%s must be set for acceptance tests (scripts/acc.sh sets it)", v)
		}
	}
}

// testClient is an API client for checks outside Terraform.
func testClient(t *testing.T) *client.Client {
	t.Helper()
	c, err := client.New(client.Options{URL: os.Getenv(EnvURL), Username: os.Getenv(EnvUsername),
		Password: os.Getenv(EnvPassword), MaxRetries: 3})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// gone checks that every resource of type typ in the state no longer exists on the server.
func gone(t *testing.T, typ string, get func(context.Context, *client.Client, *terraform.ResourceState) error) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		c := testClient(t)
		for _, rs := range s.RootModule().Resources {
			if rs.Type != typ {
				continue
			}
			err := get(context.Background(), c, rs)
			if err == nil {
				return fmt.Errorf("%s %s still exists", typ, rs.Primary.ID)
			}
			if !client.IsNotFound(err) {
				return err
			}
		}
		return nil
	}
}

func name(prefix string) string {
	return prefix + "-" + acctest.RandStringFromCharSet(8, acctest.CharSetAlphaNum)
}

func TestAccRepositoryLocal(t *testing.T) {
	n := name("tf-local")
	cfg := func(extra string) string {
		return fmt.Sprintf(`
resource "stashyard_repository" "r" {
  name   = %q
  format = "generic"
  type   = "local"
  %s
}`, n, extra)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		CheckDestroy: gone(t, "stashyard_repository", func(ctx context.Context, c *client.Client, rs *terraform.ResourceState) error {
			_, err := c.GetRepository(ctx, rs.Primary.ID)
			return err
		}),
		Steps: []resource.TestStep{
			{Config: cfg(""), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("stashyard_repository.r", "id", n),
				resource.TestCheckNoResourceAttr("stashyard_repository.r", "local"),
			)},
			{Config: cfg(`
  description    = "Build outputs"
  anonymous_read = true
  local = {
    allow_overwrite = false
    max_upload_size = 104857600
    overwrite_rules = [{ pattern = "nightly/**", allow = true }, { pattern = "releases/**", allow = false }]
    quota           = { soft_bytes = 1073741824, hard_bytes = 2147483648 }
  }
  vulnerabilities = { mode = "report-only", severities = ["critical", "high"], min_age = "72h" }
  cleanup = {
    enabled  = true
    schedule = { at = "02:00", every = "1d" }
    rules = [
      { name = "old nightlies", paths = ["nightly/**"], action = "cleanup", older_than = "30d" },
      { action = "keep", paths = ["releases/**"] },
    ]
    trash = { enabled = true, retention = "14d" }
  }`), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("stashyard_repository.r", "description", "Build outputs"),
				resource.TestCheckResourceAttr("stashyard_repository.r", "local.overwrite_rules.#", "2"),
				resource.TestCheckResourceAttr("stashyard_repository.r", "local.quota.hard_bytes", "2147483648"),
				resource.TestCheckResourceAttr("stashyard_repository.r", "cleanup.rules.0.older_than", "30d"),
				func(*terraform.State) error {
					r, err := testClient(t).GetRepository(context.Background(), n)
					if err != nil {
						return err
					}
					if r.Local == nil || r.Local.Quota == nil || *r.Local.Quota.HardBytes != 2147483648 || !*r.AnonymousRead {
						return fmt.Errorf("server has %+v", r)
					}
					return nil
				},
			)},
			{ResourceName: "stashyard_repository.r", ImportState: true, ImportStateId: n, ImportStateVerify: true,
				// Read back from the server as it writes them; the configured forms mean the same.
				ImportStateVerifyIgnore: []string{"vulnerabilities.min_age", "cleanup.schedule.every",
					"cleanup.rules.0.older_than", "cleanup.trash.retention", "local.allow_overwrite"}},
			// Back to the minimum: everything set before is cleared.
			{Config: cfg(""), Check: func(*terraform.State) error {
				r, err := testClient(t).GetRepository(context.Background(), n)
				if err != nil {
					return err
				}
				if r.Cleanup != nil || r.Vulnerabilities != nil || deref(r.AnonymousRead) || (r.Local != nil && r.Local.Quota != nil) {
					return fmt.Errorf("settings left on the server: %+v", r)
				}
				return nil
			}},
		},
	})
}

func TestAccRepositoryRemoteAndVirtual(t *testing.T) {
	local, remote, virtual := name("tf-l"), name("tf-r"), name("tf-v")
	cfg := func(remoteExtra, members string) string {
		return fmt.Sprintf(`
resource "stashyard_repository" "local" {
  name   = %q
  format = "npm"
  type   = "local"
}
resource "stashyard_repository" "remote" {
  name   = %q
  format = "npm"
  type   = "remote"
  remote = {
    url = "https://registry.example.org/npm/"
    %s
  }
}
resource "stashyard_repository" "virtual" {
  name   = %q
  format = "npm"
  type   = "virtual"
  virtual = {
    members        = %s
    default_deploy = stashyard_repository.local.name
  }
}
data "stashyard_repository" "v" {
  name = stashyard_repository.virtual.name
}
data "stashyard_repositories" "npm" {
  format     = "npm"
  depends_on = [stashyard_repository.virtual, stashyard_repository.remote]
}`, local, remote, remoteExtra, virtual, members)
	}
	both := "[stashyard_repository.local.name, stashyard_repository.remote.name]"
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		CheckDestroy: gone(t, "stashyard_repository", func(ctx context.Context, c *client.Client, rs *terraform.ResourceState) error {
			_, err := c.GetRepository(ctx, rs.Primary.ID)
			return err
		}),
		Steps: []resource.TestStep{
			{Config: cfg(`username = "reader"
    password = "upstream-password-1"
    metadata_ttl = "10m"`, "[stashyard_repository.local.name]"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("stashyard_repository.remote", "remote.metadata_ttl", "10m"),
					resource.TestCheckResourceAttr("data.stashyard_repository.v", "virtual_members.#", "1"),
					resource.TestCheckResourceAttr("data.stashyard_repository.v", "default_deploy", local),
				)},
			// A password cleared outside Terraform is set again.
			{PreConfig: func() {
				c := testClient(t)
				r, err := c.GetRepository(context.Background(), remote)
				if err == nil {
					r.Remote.Password = ptrTo("")
					_, err = c.UpdateRepository(context.Background(), remote, r)
				}
				if err != nil {
					t.Fatal(err)
				}
			},
				Config: cfg(`username = "reader"
    password = "upstream-password-1"
    metadata_ttl = "10m"`, "[stashyard_repository.local.name]"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("stashyard_repository.remote", plancheck.ResourceActionUpdate),
				}},
				Check: func(*terraform.State) error {
					r, err := testClient(t).GetRepository(context.Background(), remote)
					if err == nil && !deref(r.Remote.PasswordSet) {
						err = fmt.Errorf("the password was not set again")
					}
					return err
				}},
			{Config: cfg(`metadata_ttl = "1h"
    timeout = "30s"
    exclude = ["**/*.tgz.sig"]`, both),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("data.stashyard_repository.v", "virtual_members.1", remote),
					resource.TestCheckResourceAttr("data.stashyard_repositories.npm", "repositories.#", "3"),
					func(*terraform.State) error {
						r, err := testClient(t).GetRepository(context.Background(), remote)
						if err != nil {
							return err
						}
						// The password was removed from the configuration: it is cleared.
						if deref(r.Remote.PasswordSet) || deref(r.Remote.Username) != "" || deref(r.Remote.MetadataTTL) != "1h0m0s" {
							return fmt.Errorf("remote %+v", *r.Remote)
						}
						return nil
					},
				)},
			{ResourceName: "stashyard_repository.remote", ImportState: true, ImportStateId: remote, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"remote.metadata_ttl", "remote.timeout"}},
			{ResourceName: "stashyard_repository.virtual", ImportState: true, ImportStateId: virtual, ImportStateVerify: true},
		},
	})
}

func TestAccUserGroupPermission(t *testing.T) {
	user, sa, group, perm, repo := name("tf-user"), name("tf-sa"), name("tf-group"), name("tf-perm"), name("tf-repo")
	cfg := func(userExtra, members, grants string) string {
		return fmt.Sprintf(`
resource "stashyard_repository" "r" {
  name   = %[5]q
  format = "generic"
  type   = "local"
}
resource "stashyard_user" "u" {
  username = %[1]q
  password = "correct-horse-battery-1"
  %[6]s
}
resource "stashyard_group" "g" {
  name        = %[3]q
  description = "Platform team"
  members     = %[7]s
  token_max_lifetime = "30d"
}
resource "stashyard_user" "sa" {
  username    = %[2]q
  kind        = "service"
  owner_group = stashyard_group.g.name
}
resource "stashyard_permission" "p" {
  name         = %[4]q
  repositories = [stashyard_repository.r.name]
  grants       = %[8]s
}
data "stashyard_user" "u" {
  username   = stashyard_user.u.username
  depends_on = [stashyard_group.g]
}
data "stashyard_group" "g" {
  name = stashyard_group.g.name
}
data "stashyard_permission" "p" {
  name = stashyard_permission.p.name
}`, user, sa, group, perm, repo, userExtra, members, grants)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		CheckDestroy: resource.ComposeAggregateTestCheckFunc(
			gone(t, "stashyard_user", func(ctx context.Context, c *client.Client, rs *terraform.ResourceState) error {
				_, err := c.GetUser(ctx, rs.Primary.ID)
				return err
			}),
			gone(t, "stashyard_group", func(ctx context.Context, c *client.Client, rs *terraform.ResourceState) error {
				_, err := c.GetGroup(ctx, rs.Primary.ID)
				return err
			}),
			gone(t, "stashyard_permission", func(ctx context.Context, c *client.Client, rs *terraform.ResourceState) error {
				_, err := c.GetPermission(ctx, rs.Primary.ID)
				return err
			}),
		),
		Steps: []resource.TestStep{
			{Config: cfg(`display_name = "Example User"
  email = "owner@example.com"`, "[stashyard_user.u.username]", `[{ group = stashyard_group.g.name, actions = ["read"] }]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("stashyard_user.u", "kind", "user"),
					resource.TestCheckResourceAttr("stashyard_user.u", "password_set", "true"),
					resource.TestCheckResourceAttr("stashyard_user.sa", "kind", "service"),
					resource.TestCheckTypeSetElemAttr("data.stashyard_user.u", "groups.*", group),
					resource.TestCheckResourceAttr("data.stashyard_group.g", "token_max_lifetime", "720h0m0s"),
					resource.TestCheckResourceAttr("data.stashyard_permission.p", "grants.#", "1"),
				)},
			{Config: cfg(`display_name = "Renamed User"
  admin = true`, "[]", `[{ group = stashyard_group.g.name, actions = ["read", "deploy"] }, { user = stashyard_user.u.username, actions = ["manage"] }]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("stashyard_user.u", "admin", "true"),
					// Left out of the configuration: unchanged.
					resource.TestCheckResourceAttr("stashyard_user.u", "email", "owner@example.com"),
					resource.TestCheckResourceAttr("stashyard_group.g", "members.#", "0"),
					resource.TestCheckResourceAttr("stashyard_permission.p", "grants.#", "2"),
				)},
			{Config: cfg(`disabled = true
  email = ""`, "[]", `[{ user = stashyard_user.u.username, actions = ["read"] }]`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("stashyard_user.u", "disabled", "true"),
					resource.TestCheckResourceAttr("stashyard_user.u", "email", ""),
					resource.TestCheckResourceAttr("stashyard_user.u", "display_name", "Renamed User"),
				)},
			// A profile written elsewhere (as an SSO sign-in does) is no change while the configuration leaves it out.
			{PreConfig: func() {
				if _, err := testClient(t).UpdateUser(context.Background(), user,
					&apimodel.PatchApiV1UsersNameJSONBody{DisplayName: ptrTo("From SSO"), Email: ptrTo("owner@example.com")}); err != nil {
					t.Fatal(err)
				}
			},
				Config: cfg(`disabled = true
  email = ""`, "[]", `[{ user = stashyard_user.u.username, actions = ["read"] }]`),
				ExpectNonEmptyPlan: true, PlanOnly: true},
			{Config: cfg(`disabled = true`, "[]", `[{ user = stashyard_user.u.username, actions = ["read"] }]`),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("stashyard_user.u", plancheck.ResourceActionNoop),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("stashyard_user.u", "display_name", "From SSO"),
					resource.TestCheckResourceAttr("stashyard_user.u", "email", "owner@example.com"),
				)},
			{ResourceName: "stashyard_user.u", ImportState: true, ImportStateId: user, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"password"}},
			{ResourceName: "stashyard_user.sa", ImportState: true, ImportStateId: sa, ImportStateVerify: true},
			{ResourceName: "stashyard_group.g", ImportState: true, ImportStateId: group, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"token_max_lifetime"}},
			{ResourceName: "stashyard_permission.p", ImportState: true, ImportStateId: perm, ImportStateVerify: true},
		},
	})
}

func TestAccTokens(t *testing.T) {
	group, sa, key := name("tf-tg"), name("tf-tsa"), name("tf-key")
	cfg := func(rotate string, readOnly bool) string {
		return fmt.Sprintf(`
resource "stashyard_group" "g" {
  name = %q
}
resource "stashyard_user" "sa" {
  username    = %q
  kind        = "service"
  owner_group = stashyard_group.g.name
}
resource "stashyard_api_token" "k" {
  name        = %q
  expires_in  = "30d"
  rotate_when = { generation = %q }
}
resource "stashyard_service_account_token" "ci" {
  service_account = stashyard_user.sa.username
  name            = "ci"
  read_only       = %t
  repositories    = ["*"]
  rotate_when     = { generation = %q }
}`, group, sa, key, rotate, readOnly, rotate)
	}
	var firstSecret, firstID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		Steps: []resource.TestStep{
			{Config: cfg("1", false), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttrSet("stashyard_api_token.k", "secret"),
				resource.TestCheckResourceAttr("stashyard_service_account_token.ci", "owner", sa),
				func(s *terraform.State) error {
					rs := s.RootModule().Resources["stashyard_api_token.k"].Primary
					firstSecret, firstID = rs.Attributes["secret"], rs.ID
					// The key works.
					c, err := client.New(client.Options{URL: os.Getenv(EnvURL), Token: firstSecret})
					if err != nil {
						return err
					}
					_, err = c.ListTokens(context.Background(), "")
					return err
				},
			)},
			// Rotation: same key, new secret; the old secret stops working.
			{Config: cfg("2", false), Check: func(s *terraform.State) error {
				rs := s.RootModule().Resources["stashyard_api_token.k"].Primary
				if rs.ID != firstID || rs.Attributes["secret"] == firstSecret || rs.Attributes["secret"] == "" {
					return fmt.Errorf("rotation: id %s (was %s), secret changed %t", rs.ID, firstID, rs.Attributes["secret"] != firstSecret)
				}
				c, err := client.New(client.Options{URL: os.Getenv(EnvURL), Token: firstSecret})
				if err != nil {
					return err
				}
				if _, err := c.ListTokens(context.Background(), ""); err == nil {
					return fmt.Errorf("the old secret still works")
				}
				return nil
			}},
			// Another change replaces the key.
			{Config: cfg("2", true), Check: resource.TestCheckResourceAttr("stashyard_service_account_token.ci", "read_only", "true")},
			// So does removing a restriction, which the key would otherwise keep (read_only is Optional and Computed).
			{Config: strings.Replace(cfg("2", true), "  read_only       = true\n", "", 1),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("stashyard_service_account_token.ci", plancheck.ResourceActionReplace),
				}},
				Check: resource.TestCheckResourceAttr("stashyard_service_account_token.ci", "read_only", "false")},
			{ResourceName: "stashyard_api_token.k", ImportState: true, ImportStateVerify: true,
				// The server keeps neither the secret, nor rotate_when and expires_in, which are only inputs.
				ImportStateVerifyIgnore: []string{"secret", "rotate_when", "expires_in"}},
			{ResourceName: "stashyard_service_account_token.ci", ImportState: true, ImportStateVerify: true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					return sa + "/" + s.RootModule().Resources["stashyard_service_account_token.ci"].Primary.ID, nil
				},
				ImportStateVerifyIgnore: []string{"secret", "rotate_when"}},
		},
		CheckDestroy: func(s *terraform.State) error {
			tokens, err := testClient(t).ListAllTokens(context.Background())
			if err != nil {
				return err
			}
			for _, tk := range tokens {
				if deref(tk.Name) == key || deref(tk.Owner) == sa {
					return fmt.Errorf("key %d (%s of %s) is not revoked", deref(tk.Id), deref(tk.Name), deref(tk.Owner))
				}
			}
			return nil
		},
	})
}

// An imported key is not replaced (which would revoke it) by the first apply of a configuration that matches it:
// expires_in, which the server does not keep, is adopted, and read_only, repositories and never_expires are what
// the server has. After that apply, a change to expires_in replaces the key again, also the key the apply did not
// change.
func TestAccTokenImport(t *testing.T) {
	life, plain := name("tf-imp-life"), name("tf-imp-plain")
	ids := map[string]int{}
	cfg := func(expiresIn string, plainExpiresIn ...string) string {
		extra := ""
		if len(plainExpiresIn) > 0 {
			extra = fmt.Sprintf("\n  expires_in    = %q", plainExpiresIn[0])
		}
		return fmt.Sprintf(`
resource "stashyard_api_token" "life" {
  name       = %q
  expires_in = %q
}
resource "stashyard_api_token" "plain" {
  name          = %q
  read_only     = false
  repositories  = []%s
}`, life, expiresIn, plain, extra)
	}
	importStep := func(addr, key string) resource.TestStep {
		return resource.TestStep{Config: cfg("90d"), ResourceName: addr, ImportState: true, ImportStatePersist: true,
			ImportStateIdFunc: func(*terraform.State) (string, error) { return strconv.Itoa(ids[key]), nil }}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		Steps: []resource.TestStep{
			{
				PreConfig: func() {
					c := testClient(t)
					for k, in := range map[string]*apimodel.PostApiV1TokensJSONBody{
						life:  {Name: life, ExpiresIn: ptrTo("90d")},
						plain: {Name: plain},
					} {
						out, err := c.CreateToken(context.Background(), in)
						if err != nil {
							t.Fatal(err)
						}
						ids[k] = deref(out.Id)
					}
				},
				Config: cfg("90d"), ResourceName: "stashyard_api_token.life", ImportState: true, ImportStatePersist: true,
				ImportStateIdFunc: func(*terraform.State) (string, error) { return strconv.Itoa(ids[life]), nil },
			},
			importStep("stashyard_api_token.plain", plain),
			// expires_in is set in the state, nothing else changes; the key is the same.
			{Config: cfg("90d"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("stashyard_api_token.life", plancheck.ResourceActionUpdate),
					plancheck.ExpectResourceAction("stashyard_api_token.plain", plancheck.ResourceActionNoop),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrWith("stashyard_api_token.life", "id", func(v string) error {
						if v != strconv.Itoa(ids[life]) {
							return fmt.Errorf("key %s replaced by %s", strconv.Itoa(ids[life]), v)
						}
						return nil
					}),
					resource.TestCheckResourceAttr("stashyard_api_token.life", "expires_in", "90d"),
					resource.TestCheckResourceAttr("stashyard_api_token.life", "never_expires", "false"),
					resource.TestCheckResourceAttr("stashyard_api_token.plain", "read_only", "false"),
					resource.TestCheckResourceAttr("stashyard_api_token.plain", "repositories.#", "0"),
					resource.TestCheckNoResourceAttr("stashyard_api_token.life", "secret"),
				)},
			// Once applied, a new lifetime is a new key.
			{Config: cfg("60d"), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction("stashyard_api_token.life", plancheck.ResourceActionReplace),
			}}},
			// Also for the key that apply did not change (no Update): Read has cleared its imported flag since.
			{Config: cfg("60d", "30d"), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction("stashyard_api_token.plain", plancheck.ResourceActionReplace),
			}}},
		},
		CheckDestroy: func(s *terraform.State) error {
			tokens, err := testClient(t).ListTokens(context.Background(), "")
			if err != nil {
				return err
			}
			for _, tk := range tokens {
				if n := deref(tk.Name); n == life || n == plain {
					return fmt.Errorf("key %d (%s) is not revoked", deref(tk.Id), n)
				}
			}
			return nil
		},
	})
}

// A key made with a limited provider key is limited the same way: read_only and repositories are what the server
// made them, not an inconsistent result. A limited key cannot revoke other keys, so the last step removes the key
// with the unlimited credentials.
func TestAccTokenFromScopedKey(t *testing.T) {
	if os.Getenv(resource.EnvTfAcc) == "" {
		t.Skip("acceptance test (TF_ACC)")
	}
	preCheck(t)
	scope, key := name("tf-scope"), name("tf-scoped")
	admin := testClient(t)
	parent, err := admin.CreateToken(context.Background(), &apimodel.PostApiV1TokensJSONBody{
		Name: scope, Repositories: &[]string{scope}, ReadOnly: ptrTo(true), ExpiresIn: ptrTo("1d")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.RevokeToken(context.Background(), int64(deref(parent.Id))) })
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: protoV6Providers,
		Steps: []resource.TestStep{
			{
				Config: fmt.Sprintf(`
provider "stashyard" {
  url   = %q
  token = %q
}
resource "stashyard_api_token" "k" {
  name = %q
}`, os.Getenv(EnvURL), parent.Secret, key),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("stashyard_api_token.k", "read_only", "true"),
					resource.TestCheckResourceAttr("stashyard_api_token.k", "repositories.#", "1"),
					resource.TestCheckTypeSetElemAttr("stashyard_api_token.k", "repositories.*", scope),
					resource.TestCheckResourceAttrSet("stashyard_api_token.k", "secret"),
				),
			},
			{Config: `data "stashyard_system_info" "s" {}`},
		},
		CheckDestroy: func(*terraform.State) error {
			tokens, err := admin.ListTokens(context.Background(), "")
			for _, tk := range tokens {
				if deref(tk.Name) == key {
					return fmt.Errorf("key %d is not revoked", deref(tk.Id))
				}
			}
			return err
		},
	})
}

// The documented replace_triggered_by makes a new key in the apply that replaces its service account (which
// deletes the account's keys).
func TestAccServiceAccountReplaced(t *testing.T) {
	g1, g2, sa := name("tf-rg1"), name("tf-rg2"), name("tf-rsa")
	cfg := func(owner string) string {
		return fmt.Sprintf(`
resource "stashyard_group" "a" {
  name = %q
}
resource "stashyard_group" "b" {
  name = %q
}
resource "stashyard_user" "sa" {
  username    = %q
  kind        = "service"
  owner_group = stashyard_group.%s.name
}
resource "stashyard_service_account_token" "k" {
  service_account = stashyard_user.sa.username
  name            = "ci"
  lifecycle {
    replace_triggered_by = [stashyard_user.sa]
  }
}`, g1, g2, sa, owner)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		Steps: []resource.TestStep{
			{Config: cfg("a")},
			{Config: cfg("b"),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("stashyard_user.sa", plancheck.ResourceActionReplace),
					plancheck.ExpectResourceAction("stashyard_service_account_token.k", plancheck.ResourceActionReplace),
				}},
				Check: func(s *terraform.State) error {
					// The new key exists and belongs to the new account.
					id := s.RootModule().Resources["stashyard_service_account_token.k"].Primary.ID
					tokens, err := testClient(t).ListTokens(context.Background(), sa)
					if err != nil {
						return err
					}
					for _, tk := range tokens {
						if strconv.Itoa(deref(tk.Id)) == id {
							return nil
						}
					}
					return fmt.Errorf("key %s is not a key of the new %s", id, sa)
				}},
		},
	})
}

func TestAccWebhook(t *testing.T) {
	repo := name("tf-wh")
	cfg := func(url, events, extra string) string {
		return fmt.Sprintf(`
resource "stashyard_repository" "r" {
  name   = %q
  format = "generic"
  type   = "local"
}
resource "stashyard_webhook" "global" {
  url    = %q
  events = %s
  %s
}
resource "stashyard_webhook" "repo" {
  repository = stashyard_repository.r.name
  url        = "https://registry.example.org/hooks/repo"
  events     = ["artifact.uploaded"]
  secret     = "0123456789abcdef-repo"
}`, repo, url, events, extra)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		CheckDestroy: gone(t, "stashyard_webhook", func(ctx context.Context, c *client.Client, rs *terraform.ResourceState) error {
			id, _ := strconv.ParseInt(rs.Primary.ID, 10, 64)
			_, err := c.GetWebhook(ctx, "", id)
			return err
		}),
		Steps: []resource.TestStep{
			{Config: cfg("https://registry.example.org/hooks/a", `["*"]`, ""), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttrSet("stashyard_webhook.global", "secret"), // generated
				resource.TestCheckResourceAttr("stashyard_webhook.global", "enabled", "true"),
				resource.TestCheckResourceAttr("stashyard_webhook.repo", "repository", repo),
			)},
			// A new url (the secret in the state goes along), events and description; disabled.
			{Config: cfg("https://registry.example.org/hooks/b", `["artifact.deleted", "user.disabled"]`,
				`enabled = false
  description = "Audit feed"`), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("stashyard_webhook.global", "events.#", "2"),
				resource.TestCheckResourceAttr("stashyard_webhook.global", "enabled", "false"),
			)},
			{ResourceName: "stashyard_webhook.global", ImportState: true, ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"secret"}},
			{ResourceName: "stashyard_webhook.repo", ImportState: true, ImportStateVerify: true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					return repo + "/" + s.RootModule().Resources["stashyard_webhook.repo"].Primary.ID, nil
				},
				ImportStateVerifyIgnore: []string{"secret"}},
		},
	})
}

func TestAccCITrust(t *testing.T) {
	group, sa, rule := name("tf-cg"), name("tf-csa"), name("tf-rule")
	cfg := func(claims, extra string) string {
		return fmt.Sprintf(`
resource "stashyard_group" "g" {
  name = %q
}
resource "stashyard_user" "sa" {
  username    = %q
  kind        = "service"
  owner_group = stashyard_group.g.name
}
resource "stashyard_ci_trust" "t" {
  name            = %q
  issuer          = "https://token.actions.githubusercontent.com"
  audience        = "https://registry.example.org"
  claims          = %s
  service_account = stashyard_user.sa.username
  %s
}`, group, sa, rule, claims, extra)
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		CheckDestroy: gone(t, "stashyard_ci_trust", func(ctx context.Context, c *client.Client, rs *terraform.ResourceState) error {
			_, err := c.GetTrustRule(ctx, rs.Primary.ID)
			return err
		}),
		Steps: []resource.TestStep{
			{Config: cfg(`{ repository = "example-org/*" }`, ""),
				Check: resource.TestCheckResourceAttr("stashyard_ci_trust.t", "token_lifetime", "1h")},
			{Config: cfg(`{ repository = "example-org/example-repo", ref = "refs/heads/main" }`, `read_only = true
  repositories = ["*"]
  token_lifetime = "30m"`), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("stashyard_ci_trust.t", "claims.ref", "refs/heads/main"),
				resource.TestCheckResourceAttr("stashyard_ci_trust.t", "token_lifetime", "30m"),
			)},
			{ResourceName: "stashyard_ci_trust.t", ImportState: true, ImportStateId: rule, ImportStateVerify: true},
			// Removing token_lifetime goes back to the default.
			{Config: cfg(`{ repository = "example-org/example-repo", ref = "refs/heads/main" }`, ""),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("stashyard_ci_trust.t", plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("stashyard_ci_trust.t", "token_lifetime", "1h"),
					func(*terraform.State) error {
						r, err := testClient(t).GetTrustRule(context.Background(), rule)
						if err == nil && !sameDuration(deref(r.TokenLifetime), "1h") {
							err = fmt.Errorf("token lifetime %q on the server", deref(r.TokenLifetime))
						}
						return err
					},
				)},
			{ResourceName: "stashyard_ci_trust.t", ImportState: true, ImportStateId: rule, ImportStateVerify: true},
		},
	})
}

func TestAccVulnerabilityException(t *testing.T) {
	repo := name("tf-ex")
	expires := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	cfg := func(reason string) string {
		return fmt.Sprintf(`
resource "stashyard_repository" "r" {
  name   = %q
  format = "npm"
  type   = "local"
}
resource "stashyard_vulnerability_exception" "e" {
  repository = stashyard_repository.r.name
  package    = "pkg:npm/lodash"
  versions   = "<4.17.21"
  advisories = ["CVE-2021-23337"]
  reason     = %q
  expires_at = %q
}`, repo, reason, expires)
	}
	var firstID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		CheckDestroy: gone(t, "stashyard_vulnerability_exception", func(ctx context.Context, c *client.Client, rs *terraform.ResourceState) error {
			id, _ := strconv.ParseInt(rs.Primary.ID, 10, 64)
			_, err := c.GetException(ctx, id)
			return err
		}),
		Steps: []resource.TestStep{
			{Config: cfg("Not reachable from our code"), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("stashyard_vulnerability_exception.e", "ecosystem", "npm"),
				resource.TestCheckResourceAttr("stashyard_vulnerability_exception.e", "package_name", "lodash"),
				resource.TestCheckResourceAttr("stashyard_vulnerability_exception.e", "expired", "false"),
				func(s *terraform.State) error {
					firstID = s.RootModule().Resources["stashyard_vulnerability_exception.e"].Primary.ID
					return nil
				},
			)},
			// A change replaces the exception.
			{Config: cfg("Fixed in the next release"), Check: func(s *terraform.State) error {
				if id := s.RootModule().Resources["stashyard_vulnerability_exception.e"].Primary.ID; id == firstID {
					return fmt.Errorf("exception %s was not replaced", id)
				}
				return nil
			}},
			{ResourceName: "stashyard_vulnerability_exception.e", ImportState: true, ImportStateVerify: true},
		},
	})
}

// An exception that expires stays in the state with a warning and an empty plan (an error would fail every plan of
// the workspace); a future expires_at then replaces it.
func TestAccVulnerabilityExceptionExpires(t *testing.T) {
	repo := name("tf-exx")
	soon := time.Now().Add(20 * time.Second).UTC().Truncate(time.Second)
	later := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	cfg := func(expires string) string {
		return fmt.Sprintf(`
resource "stashyard_repository" "r" {
  name   = %q
  format = "npm"
  type   = "local"
}
resource "stashyard_vulnerability_exception" "e" {
  repository = stashyard_repository.r.name
  package    = "pkg:npm/lodash"
  advisories = ["CVE-2021-23337"]
  reason     = "Not reachable from our code"
  expires_at = %q
}`, repo, expires)
	}
	var firstID string
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		Steps: []resource.TestStep{
			{Config: cfg(soon.Format(time.RFC3339)), Check: func(s *terraform.State) error {
				firstID = s.RootModule().Resources["stashyard_vulnerability_exception.e"].Primary.ID
				return nil
			}},
			{
				PreConfig: func() { time.Sleep(time.Until(soon.Add(2 * time.Second))) },
				Config:    cfg(soon.Format(time.RFC3339)),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("stashyard_vulnerability_exception.e", plancheck.ResourceActionNoop),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("stashyard_vulnerability_exception.e", "expired", "true"),
					resource.TestCheckResourceAttrPtr("stashyard_vulnerability_exception.e", "id", &firstID),
				),
			},
			{Config: cfg(later),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("stashyard_vulnerability_exception.e", plancheck.ResourceActionReplace),
				}},
				Check: resource.TestCheckResourceAttr("stashyard_vulnerability_exception.e", "expired", "false")},
		},
	})
}

// The server normalises a package's name and trims the reason. The configured spelling is no change, after an
// apply and after an import (a plannable import must plan nothing but the import).
func TestAccVulnerabilityExceptionNormalised(t *testing.T) {
	npm, pypi := name("tf-exn"), name("tf-exp")
	expires := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	cfg := fmt.Sprintf(`
resource "stashyard_repository" "npm" {
  name   = %[1]q
  format = "npm"
  type   = "local"
}
resource "stashyard_repository" "pypi" {
  name   = %[2]q
  format = "pypi"
  type   = "local"
}
resource "stashyard_vulnerability_exception" "scoped" {
  repository = stashyard_repository.npm.name
  package    = "pkg:npm/@angular/core"
  advisories = ["CVE-2025-66035"]
  reason     = <<-EOT
    The affected API is not used.
    Reviewed by the platform team.
  EOT
  expires_at = %[3]q
}
resource "stashyard_vulnerability_exception" "case" {
  repository = stashyard_repository.pypi.name
  package    = "pkg:pypi/Django"
  advisories = ["*"]
  reason     = "  Internal admin only.  "
  expires_at = %[3]q
}
resource "stashyard_vulnerability_exception" "underscore" {
  repository = stashyard_repository.pypi.name
  package    = "pkg:pypi/Foo_Bar"
  rules      = ["license"]
  reason     = "Licence reviewed."
  expires_at = %[3]q
}`, npm, pypi, expires)
	importStep := func(addr string) resource.TestStep {
		return resource.TestStep{Config: cfg, ResourceName: addr, ImportState: true, ImportStateKind: resource.ImportBlockWithID}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		Steps: []resource.TestStep{
			{Config: cfg, Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("stashyard_vulnerability_exception.scoped", "package", "pkg:npm/@angular/core"),
				resource.TestCheckResourceAttr("stashyard_vulnerability_exception.scoped", "package_name", "@angular/core"),
				resource.TestCheckResourceAttr("stashyard_vulnerability_exception.case", "package_name", "django"),
				resource.TestCheckResourceAttr("stashyard_vulnerability_exception.case", "reason", "  Internal admin only.  "),
				resource.TestCheckResourceAttr("stashyard_vulnerability_exception.underscore", "package_name", "foo-bar"),
			)},
			importStep("stashyard_vulnerability_exception.scoped"),
			importStep("stashyard_vulnerability_exception.case"),
			importStep("stashyard_vulnerability_exception.underscore"),
		},
	})
}

// An expired key is replaced by the next apply, which revokes it. An expired exception warns and plans no change
// until its expires_at moves to the future, which replaces it and deletes the expired one.
func TestAccExpiry(t *testing.T) {
	if os.Getenv(resource.EnvTfAcc) == "" {
		t.Skip("acceptance test (TF_ACC)")
	}
	preCheck(t)
	// The provider runs in this process: a key counts as expired at once, not five minutes after its expiry.
	skew := expirySkew
	expirySkew = 0
	t.Cleanup(func() { expirySkew = skew })
	ctx := context.Background()
	admin := testClient(t)
	repo, key := name("tf-expiry"), name("tf-expiring")
	if _, err := admin.CreateRepository(ctx, &apimodel.Repository{Name: repo, Format: "npm", Kind: apimodel.Local}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.DeleteRepository(context.Background(), repo) })
	soon := time.Now().Add(5 * time.Second).UTC().Truncate(time.Second)
	tk, err := admin.CreateToken(ctx, &apimodel.PostApiV1TokensJSONBody{Name: key, ExpiresAt: &soon})
	if err != nil {
		t.Fatal(err)
	}
	ex, err := admin.CreateException(ctx, &apimodel.VulnException{Repository: repo, Package: ptrTo("pkg:npm/lodash"),
		Advisories: &[]string{"CVE-2021-23337"}, Reason: "Short-lived.", ExpiresAt: soon})
	if err != nil {
		t.Fatal(err)
	}
	oldKey, oldEx := deref(tk.Id), deref(ex.Id)
	cfg := func(expiresAt string) string {
		return fmt.Sprintf(`
resource "stashyard_api_token" "k" {
  name = %q
}
resource "stashyard_vulnerability_exception" "e" {
  repository = %q
  package    = "pkg:npm/lodash"
  advisories = ["CVE-2021-23337"]
  reason     = "Short-lived."
  expires_at = %q
}`, key, repo, expiresAt)
	}
	later := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: protoV6Providers,
		Steps: []resource.TestStep{
			{Config: cfg(soon.Format(time.RFC3339)), ResourceName: "stashyard_api_token.k", ImportState: true, ImportStatePersist: true,
				ImportStateId: strconv.Itoa(oldKey)},
			{Config: cfg(soon.Format(time.RFC3339)), ResourceName: "stashyard_vulnerability_exception.e", ImportState: true,
				ImportStatePersist: true, ImportStateId: strconv.FormatInt(oldEx, 10)},
			// Both expired: the key is replaced (and revoked); the exception, whose expires_at is in the past, is not.
			{PreConfig: func() { time.Sleep(time.Until(soon) + time.Second) },
				Config: cfg(soon.Format(time.RFC3339)),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("stashyard_api_token.k", plancheck.ResourceActionReplace),
					plancheck.ExpectResourceAction("stashyard_vulnerability_exception.e", plancheck.ResourceActionNoop),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("stashyard_vulnerability_exception.e", "expired", "true"),
					func(*terraform.State) error {
						tokens, err := admin.ListTokens(ctx, "")
						if err != nil {
							return err
						}
						for _, tk := range tokens {
							if deref(tk.Id) == oldKey {
								return fmt.Errorf("the expired key %d was not revoked", oldKey)
							}
						}
						return nil
					},
				)},
			{Config: cfg(later),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("stashyard_api_token.k", plancheck.ResourceActionNoop),
					plancheck.ExpectResourceAction("stashyard_vulnerability_exception.e", plancheck.ResourceActionReplace),
				}},
				Check: func(*terraform.State) error {
					if _, err := admin.GetException(ctx, oldEx); !client.IsNotFound(err) {
						return fmt.Errorf("the expired exception %d was not deleted: %w", oldEx, err)
					}
					return nil
				}},
		},
	})
}

func TestAccSetting(t *testing.T) {
	cfg := func(maxLife string, buildRules string) string {
		return fmt.Sprintf(`
resource "stashyard_setting" "keys" {
  key = "tokenPolicy"
  token_policy = {
    max_lifetime     = %q
    default_lifetime = "30d"
  }
}
resource "stashyard_setting" "vuln" {
  key = "vulnerabilityPolicy"
  vulnerability_policy = {
    mode       = "report-only"
    severities = ["critical"]
    min_age    = "24h"
  }
}
resource "stashyard_setting" "builds" {
  key = "buildRetention"
  build_retention = {
    schedule = { at = "03:00", every = "24h" }
    rules    = %s
  }
}
data "stashyard_system_info" "s" {}
data "stashyard_formats" "f" {
  names = ["generic", "maven"]
}`, maxLife, buildRules)
	}
	rules := `[
      { builds = ["release-*"], action = "keep" },
      {
        name        = "nightlies"
        builds      = ["nightly-*", "app-*"]
        older_than  = "30d"
        keep_latest = 10
        exclude     = { promotion_status = ["released"], properties = { retain = "true" }, open = false }
      },
    ]`
	fewer := `[{ builds = ["nightly-*"], keep_latest = 5, delete_artifacts = true }]`
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		CheckDestroy: func(*terraform.State) error {
			all, err := testClient(t).ListSettings(context.Background())
			if err != nil {
				return err
			}
			for k, s := range all {
				if s.Source != nil && string(*s.Source) == "database" {
					return fmt.Errorf("setting %s was not reset", k)
				}
			}
			return nil
		},
		Steps: []resource.TestStep{
			{Config: cfg("180d", rules), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("stashyard_setting.builds", "build_retention.rules.#", "2"),
				resource.TestCheckResourceAttr("stashyard_setting.builds", "build_retention.schedule.every", "24h"),
				resource.TestCheckResourceAttr("stashyard_setting.builds", "build_retention.rules.1.exclude.open", "false"),
				func(*terraform.State) error {
					all, err := testClient(t).ListSettings(context.Background())
					if err != nil {
						return err
					}
					v, _ := all["buildRetention"].Value.(map[string]any)
					if rs, _ := v["rules"].([]any); len(rs) != 2 || deref(all["buildRetention"].Source) != apimodel.Database {
						return fmt.Errorf("server has %+v", all["buildRetention"])
					}
					return nil
				},
				resource.TestCheckResourceAttr("stashyard_setting.keys", "token_policy.max_lifetime", "180d"),
				resource.TestCheckResourceAttrSet("data.stashyard_system_info.s", "version"),
				resource.TestCheckResourceAttr("data.stashyard_formats.f", "formats.#", "2"),
				resource.TestCheckResourceAttr("data.stashyard_formats.f", "formats.1.name", "maven"),
				resource.TestCheckTypeSetElemAttr("data.stashyard_formats.f", "formats.1.features.*", "local.versionPolicy"),
			)},
			{Config: cfg("365d", rules), Check: resource.TestCheckResourceAttr("stashyard_setting.keys", "token_policy.max_lifetime", "365d")},
			{ResourceName: "stashyard_setting.builds", ImportState: true, ImportStateId: "buildRetention", ImportStateVerify: true,
				// Read back as the server writes it (1d); the configured form means the same.
				ImportStateVerifyIgnore: []string{"build_retention.schedule.every"}},
			// Refused at plan time, as the server would refuse it at apply.
			{Config: cfg("365d", `[{ builds = ["nightly-*"], action = "keep", older_than = "30d" }]`),
				ExpectError: regexp.MustCompile("Keep rule with criteria")},
			{Config: cfg("365d", fewer), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("stashyard_setting.builds", "build_retention.rules.#", "1"),
				resource.TestCheckResourceAttr("stashyard_setting.builds", "build_retention.rules.0.delete_artifacts", "true"),
				resource.TestCheckNoResourceAttr("stashyard_setting.builds", "build_retention.rules.0.exclude"),
			)},
			{ResourceName: "stashyard_setting.keys", ImportState: true, ImportStateId: "tokenPolicy", ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"token_policy.max_lifetime", "token_policy.default_lifetime"}},
			{ResourceName: "stashyard_setting.vuln", ImportState: true, ImportStateId: "vulnerabilityPolicy", ImportStateVerify: true,
				ImportStateVerifyIgnore: []string{"vulnerability_policy.min_age"}},
		},
	})
}

// TestAccTokenAuth signs in with an API key (STASHYARD_TOKEN) instead of a username and password.
func TestAccTokenAuth(t *testing.T) {
	token := os.Getenv("STASHYARD_TEST_BOOTSTRAP_TOKEN")
	if token == "" {
		t.Skip("STASHYARD_TEST_BOOTSTRAP_TOKEN is not set")
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		Steps: []resource.TestStep{{
			Config: fmt.Sprintf(`
provider "stashyard" {
  url      = %q
  token    = %q
}
data "stashyard_repositories" "all" {}`, os.Getenv(EnvURL), token),
			Check: resource.TestCheckResourceAttrSet("data.stashyard_repositories.all", "repositories.#"),
		}},
	})
}
