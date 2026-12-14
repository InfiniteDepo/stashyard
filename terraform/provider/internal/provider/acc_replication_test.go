// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
	"github.com/infinitedepo/stashyard/terraform/provider/internal/client"
)

func repositoryGone(t *testing.T) resource.TestCheckFunc {
	return gone(t, "stashyard_repository", func(ctx context.Context, c *client.Client, rs *terraform.ResourceState) error {
		_, err := c.GetRepository(ctx, rs.Primary.ID)
		return err
	})
}

// serverReplication checks the server's local.replication of a repository.
func serverReplication(t *testing.T, name string, enabled bool, peers ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		r, err := testClient(t).GetRepository(context.Background(), name)
		if err != nil {
			return err
		}
		var on bool
		var got []string
		if r.Local != nil && r.Local.Replication != nil {
			on, got = deref(r.Local.Replication.Enabled), deref(r.Local.Replication.Peers)
		}
		slices.Sort(got)
		slices.Sort(peers)
		if on != enabled || !slices.Equal(got, peers) {
			return fmt.Errorf("server replication: enabled %v, peers %v; want %v, %v", on, got, enabled, peers)
		}
		return nil
	}
}

// A home's replication: created, changed and imported without a difference, and kept by an update of an unrelated
// field (before local.replication was modelled, every update turned it off).
func TestAccRepositoryReplication(t *testing.T) {
	n := name("tf-home")
	cfg := func(desc, replication string) string {
		return fmt.Sprintf(`
resource "stashyard_repository" "r" {
  name        = %q
  format      = "generic"
  type        = "local"
  description = %q
  local = {
    max_upload_size = 1048576
    %s
  }
}`, n, desc, replication)
	}
	const r = "stashyard_repository.r"
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		CheckDestroy:             repositoryGone(t),
		Steps: []resource.TestStep{
			{Config: cfg("Libraries", `replication = { enabled = true, peers = ["dr-west"] }`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(r, "local.replication.enabled", "true"),
					resource.TestCheckTypeSetElemAttr(r, "local.replication.peers.*", "dr-west"),
					serverReplication(t, n, true, "dr-west"),
				)},
			// The regression: an update of another field keeps replication on, with its peers.
			{Config: cfg("Libraries, mirrored", `replication = { enabled = true, peers = ["dr-west"] }`),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(r, plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(r, "description", "Libraries, mirrored"),
					serverReplication(t, n, true, "dr-west"),
				)},
			{Config: cfg("Libraries, mirrored", `replication = { enabled = true, peers = ["dr-west", "dr-east"] }`),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(r, plancheck.ResourceActionUpdate),
				}},
				Check: serverReplication(t, n, true, "dr-east", "dr-west")},
			{ResourceName: r, ImportState: true, ImportStateId: n, ImportStateVerify: true},
			// Imported with an import block, the configuration plans no change.
			{ResourceName: r, ImportState: true, ImportStateKind: resource.ImportBlockWithID, ImportStateId: n},
			// Removed from the configuration: off.
			{Config: cfg("Libraries, mirrored", ""), Check: serverReplication(t, n, false)},
		},
	})
}

// selfPeer registers this site as a replication peer of its own, with a url, so that a replica here can replicate
// a home here: the peer is granted the home's repository and pulls it over the replication API. The stack allows
// http peers (test/docker-compose.yml). It is deleted when the test ends.
func selfPeer(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	c := testClient(t)
	peer := name("tfself")
	var created struct {
		Secret string `json:"secret"`
	}
	err := c.Do(ctx, http.MethodPost, "/api/v1/replication/peers", nil, map[string]string{"name": peer}, nil)
	if err == nil {
		err = c.Do(ctx, http.MethodPost, "/api/v1/replication/peers/"+peer+"/keys", nil, map[string]string{}, &created)
	}
	if err == nil {
		// The node's own address inside its container.
		err = c.Do(ctx, http.MethodPut, "/api/v1/replication/peers/"+peer, nil,
			map[string]string{"name": peer, "url": "http://127.0.0.1:8080", "key": created.Secret}, nil)
	}
	if err != nil {
		t.Fatalf("creating the peer: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Do(ctx, http.MethodDelete, "/api/v1/replication/peers/"+peer, nil, nil, nil); err != nil && !client.IsNotFound(err) {
			t.Errorf("deleting the peer: %v", err)
		}
	})
	return peer
}

// waitForHomeCopy waits until the replica holds its home's description, which the puller copies.
func waitForHomeCopy(t *testing.T, replica, desc string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		var r *apimodel.Repository
		var err error
		for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
			if r, err = testClient(t).GetRepository(context.Background(), replica); err == nil && deref(r.Description) == desc {
				return nil
			}
		}
		if err != nil {
			return err
		}
		return fmt.Errorf("the replica's description is %q, not its home's %q", deref(r.Description), desc)
	}
}

// A replica: created without its home's values, which replication then copies to it without a plan to undo them;
// a change of its filters made in place; imported; and replaced when local.replica is removed, since a replica
// stays one.
func TestAccRepositoryReplica(t *testing.T) {
	home, replica := name("tf-home"), name("tf-replica")
	var peer string
	cfg := func(replicaLocal string) string {
		return fmt.Sprintf(`
resource "stashyard_repository" "home" {
  name        = %q
  format      = "generic"
  type        = "local"
  description = "The home"
  local = {
    allow_overwrite = true
    max_upload_size = 2097152
    replication     = { enabled = true, peers = [%q] }
  }
}
resource "stashyard_repository" "replica" {
  name       = %q
  format     = "generic"
  type       = "local"
  local      = %s
  depends_on = [stashyard_repository.home]
}`, home, peer, replica, replicaLocal)
	}
	replicaOf := func(extra string) string {
		return fmt.Sprintf(`{
    replica = { peer = %q, repository = stashyard_repository.home.name%s }
  }`, peer, extra)
	}
	const r = "stashyard_repository.replica"
	// The configurations name the peer: it is made before the steps are.
	if os.Getenv(resource.EnvTfAcc) == "" {
		t.Skip("acceptance test: set " + resource.EnvTfAcc)
	}
	preCheck(t)
	peer = selfPeer(t)
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { preCheck(t) },
		ProtoV6ProviderFactories: protoV6Providers,
		CheckDestroy:             repositoryGone(t),
		Steps: []resource.TestStep{
			{Config: cfg(replicaOf("")), Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(r, "local.replica.peer", peer),
				resource.TestCheckResourceAttr(r, "local.replica.repository", home),
				waitForHomeCopy(t, replica, "The home"),
			)},
			// The home's values are in the state now, with no change planned.
			{Config: cfg(replicaOf("")), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(r, plancheck.ResourceActionNoop),
			}}, Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(r, "description", "The home"),
				resource.TestCheckResourceAttr(r, "local.allow_overwrite", "true"),
				resource.TestCheckResourceAttr(r, "local.max_upload_size", "2097152"),
			)},
			// Filters change in place; the copied values stay.
			{Config: cfg(replicaOf(`, include = ["releases/**"], exclude = ["**/*.tmp"]`)),
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectResourceAction(r, plancheck.ResourceActionUpdate),
				}},
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(r, "local.replica.include.0", "releases/**"),
					func(*terraform.State) error {
						rp, err := testClient(t).GetRepository(context.Background(), replica)
						if err != nil {
							return err
						}
						if rp.Local == nil || rp.Local.Replica == nil || deref(rp.Local.Replica.Exclude)[0] != "**/*.tmp" ||
							deref(rp.Description) != "The home" {
							return fmt.Errorf("server has %+v", rp.Local)
						}
						return nil
					},
				)},
			{ResourceName: r, ImportState: true, ImportStateId: replica, ImportStateVerify: true},
			// Imported with an import block, the configuration plans no change.
			{ResourceName: r, ImportState: true, ImportStateKind: resource.ImportBlockWithID, ImportStateId: replica},
			// A replica stays one: without local.replica it is replaced by an ordinary repository.
			{Config: cfg("{}"), ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(r, plancheck.ResourceActionReplace),
			}}, Check: func(*terraform.State) error {
				rp, err := testClient(t).GetRepository(context.Background(), replica)
				if err == nil && rp.Local != nil && rp.Local.Replica != nil {
					err = fmt.Errorf("still a replica: %+v", rp.Local.Replica)
				}
				return err
			}},
		},
	})
}
