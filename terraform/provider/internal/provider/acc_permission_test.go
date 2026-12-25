// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
	"github.com/infinitedepo/stashyard/terraform/provider/internal/client"
)

// Build-name permissions (ADR 0022): build patterns and everyone grants are applied, read back, imported and
// cleared as configured; a change made outside Terraform shows in the plan.
func TestAccPermissionBuilds(t *testing.T) {
	perm, group, repo := name("tf-bperm"), name("tf-bgroup"), name("tf-brepo")
	cfg := func(target string) string {
		return fmt.Sprintf(`
resource "stashyard_repository" "r" {
  name   = %[2]q
  format = "generic"
  type   = "local"
}
resource "stashyard_group" "g" {
  name = %[3]q
}
resource "stashyard_permission" "p" {
  name = %[1]q
  %[4]s
}
data "stashyard_permission" "p" {
  name = stashyard_permission.p.name
}
data "stashyard_groups" "all" {
  depends_on = [stashyard_group.g]
}
data "stashyard_users" "people" {
  kind = "user"
}`, perm, repo, group, target)
	}
	buildsOnly := `builds = ["app-*", "team-a-*"]
  grants = [
    { group = stashyard_group.g.name, actions = ["deploy", "annotate"] },
    { everyone = true, actions = ["read"] },
  ]`
	both := `repositories = [stashyard_repository.r.name]
  paths        = ["releases/**"]
  builds       = ["app-*"]
  grants = [
    { group = stashyard_group.g.name, everyone = false, actions = ["deploy"] },
    { everyone = true, actions = ["read"] },
  ]`
	reposOnly := `repositories = [stashyard_repository.r.name]
  grants       = [{ group = stashyard_group.g.name, actions = ["read"] }]`
	server := func(check func(*apimodel.PermissionTarget) error) resource.TestCheckFunc {
		return func(*terraform.State) error {
			p, err := testClient(t).GetPermission(context.Background(), perm)
			if err != nil {
				return err
			}
			return check(p)
		}
	}
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		CheckDestroy: gone(t, "stashyard_permission", func(ctx context.Context, c *client.Client, rs *terraform.ResourceState) error {
			_, err := c.GetPermission(ctx, rs.Primary.ID)
			return err
		}),
		Steps: []resource.TestStep{
			{Config: cfg(buildsOnly), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("stashyard_permission.p", "builds.#", "2"),
				resource.TestCheckNoResourceAttr("stashyard_permission.p", "repositories"),
				resource.TestCheckTypeSetElemNestedAttrs("stashyard_permission.p", "grants.*",
					map[string]string{"everyone": "true", "actions.#": "1"}),
				resource.TestCheckTypeSetElemAttr("data.stashyard_permission.p", "builds.*", "team-a-*"),
				resource.TestCheckResourceAttr("data.stashyard_permission.p", "repositories.#", "0"),
				resource.TestCheckTypeSetElemNestedAttrs("data.stashyard_permission.p", "grants.*",
					map[string]string{"group": group, "everyone": "false"}),
				resource.TestCheckTypeSetElemNestedAttrs("data.stashyard_groups.all", "groups.*", map[string]string{"name": group}),
				resource.TestCheckTypeSetElemNestedAttrs("data.stashyard_users.people", "users.*",
					map[string]string{"username": "admin", "kind": "user", "admin": "true"}),
				server(func(p *apimodel.PermissionTarget) error {
					gs := deref(p.Grants)
					if len(deref(p.Builds)) != 2 || len(deref(p.Repositories)) != 0 || len(gs) != 2 ||
						!slices.ContainsFunc(gs, func(g struct {
							Actions  []apimodel.Action `json:"actions"`
							Everyone *bool             `json:"everyone,omitempty"`
							Group    *string           `json:"group,omitempty"`
							User     *string           `json:"user,omitempty"`
						}) bool {
							return deref(g.Everyone)
						}) {
						return fmt.Errorf("server has %+v", p)
					}
					return nil
				}),
			)},
			{ResourceName: "stashyard_permission.p", ImportState: true, ImportStateId: perm, ImportStateVerify: true},
			// Patterns changed outside Terraform: the plan puts them back.
			{PreConfig: func() {
				p, err := testClient(t).GetPermission(context.Background(), perm)
				if err != nil {
					t.Fatal(err)
				}
				p.Builds = &[]string{"**"}
				if _, err := testClient(t).UpdatePermission(context.Background(), perm, p); err != nil {
					t.Fatal(err)
				}
			}, Config: cfg(buildsOnly), PlanOnly: true, ExpectNonEmptyPlan: true},
			{Config: cfg(both), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("stashyard_permission.p", "builds.#", "1"),
				resource.TestCheckResourceAttr("stashyard_permission.p", "paths.#", "1"),
				resource.TestCheckTypeSetElemNestedAttrs("stashyard_permission.p", "grants.*",
					map[string]string{"group": group, "everyone": "false"}),
				server(func(p *apimodel.PermissionTarget) error {
					if !slices.Equal(deref(p.Builds), []string{"app-*"}) || !slices.Equal(deref(p.Repositories), []string{repo}) {
						return fmt.Errorf("server has %+v", p)
					}
					return nil
				}),
			)},
			// Builds removed from the configuration are cleared on the server.
			{Config: cfg(reposOnly), Check: server(func(p *apimodel.PermissionTarget) error {
				if len(deref(p.Builds)) != 0 || len(deref(p.Grants)) != 1 {
					return fmt.Errorf("server has %+v", p)
				}
				return nil
			})},
		},
	})
}

// A target made outside Terraform with build patterns and an everyone grant, as default-builds is, imports with an
// import block into a configuration that plans no change.
func TestAccPermissionBuildsImported(t *testing.T) {
	perm := name("tf-bimp")
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		CheckDestroy: gone(t, "stashyard_permission", func(ctx context.Context, c *client.Client, rs *terraform.ResourceState) error {
			_, err := c.GetPermission(ctx, rs.Primary.ID)
			return err
		}),
		Steps: []resource.TestStep{
			{PreConfig: func() {
				if _, err := testClient(t).CreatePermission(context.Background(), &apimodel.PermissionTarget{Name: perm,
					Builds: &[]string{"**"}, Grants: &[]struct {
						Actions  []apimodel.Action `json:"actions"`
						Everyone *bool             `json:"everyone,omitempty"`
						Group    *string           `json:"group,omitempty"`
						User     *string           `json:"user,omitempty"`
					}{{Everyone: ptrTo(true), Actions: []apimodel.Action{"read", "deploy", "annotate", "delete"}}}}); err != nil {
					t.Fatal(err)
				}
			},
				Config: fmt.Sprintf(`
import {
  to = stashyard_permission.d
  id = %[1]q
}
resource "stashyard_permission" "d" {
  name   = %[1]q
  builds = ["**"]
  grants = [{ everyone = true, actions = ["read", "deploy", "annotate", "delete"] }]
}`, perm),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction("stashyard_permission.d", plancheck.ResourceActionNoop),
				}},
				Check: resource.TestCheckResourceAttr("stashyard_permission.d", "builds.0", "**")},
		},
	})
}
