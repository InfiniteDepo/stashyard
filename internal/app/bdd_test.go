// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cucumber/godog"
)

// TestFeatures runs the Gherkin features in test/bdd/features (requirements §13, layer 4) against a two-node
// in-process cluster. Each scenario gets its own repositories and users: the names in a feature are local to it.
func TestFeatures(t *testing.T) {
	nodes := cluster(t, 2)
	var seq atomic.Int64
	suite := godog.TestSuite{
		Name: "stashyard",
		ScenarioInitializer: func(sc *godog.ScenarioContext) {
			w := &world{nodes: nodes, id: seq.Add(1)}
			w.register(sc)
		},
		Options: &godog.Options{Format: "pretty", NoColors: true, Paths: []string{"../../test/bdd/features"}, TestingT: t, Strict: true},
	}
	if suite.Run() != 0 {
		t.Fatal("feature scenarios failed")
	}
}

// world is one scenario's state.
type world struct {
	nodes []*node
	id    int64
	users map[string]string // user name in the feature -> Authorization header
	code  int
	body  []byte
}

// name is the scenario's own name for a repository or user named n in the feature.
func (w *world) name(n string) string { return fmt.Sprintf("%s-s%d", n, w.id) }

func (w *world) request(node int, method, path string, body io.Reader, hdr map[string]string) error {
	req, err := http.NewRequest(method, w.nodes[node].url+path, body)
	if err != nil {
		return err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	w.code = res.StatusCode
	w.body, err = io.ReadAll(res.Body)
	return err
}

// must sends a request as the administrator and fails unless it gets want.
func (w *world) must(want int, method, path, body string, extra ...string) error {
	hdr := map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json"}
	for i := 0; i+1 < len(extra); i += 2 {
		hdr[extra[i]] = extra[i+1]
	}
	if err := w.request(0, method, path, strings.NewReader(body), hdr); err != nil {
		return err
	}
	if w.code != want {
		return fmt.Errorf("%s %s: %d, want %d: %s", method, path, w.code, want, w.body)
	}
	return nil
}

func (w *world) auth(user string) map[string]string {
	if user == "" {
		return nil
	}
	return map[string]string{"Authorization": w.users[user]}
}

func (w *world) register(sc *godog.ScenarioContext) {
	w.users = map[string]string{}
	admin := map[string]string{"Authorization": "Bearer " + token}

	repoStep := func(name string, anonymous bool, cleanup string) error {
		body := fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local","anonymousRead":%t%s}`, w.name(name), anonymous, cleanup)
		return w.must(201, "POST", "/api/v1/repositories", body)
	}
	sc.Step(`^a local generic repository "([^"]*)"$`, func(r string) error { return repoStep(r, false, "") })
	sc.Step(`^a local generic repository "([^"]*)" that allows anonymous reads$`, func(r string) error { return repoStep(r, true, "") })
	sc.Step(`^a local generic repository "([^"]*)" where "([^"]*)" older than (\d+) days is cleaned up and "([^"]*)" is kept forever$`,
		func(r, clean string, days int, keep string) error {
			return repoStep(r, false, fmt.Sprintf(`,"cleanup":{"rules":[{"name":"keep","paths":[%q],"action":"keep"},
				{"name":"clean","paths":[%q],"action":"cleanup","olderThan":"%dd"}]}`, keep, clean, days))
		})
	sc.Step(`^a user "([^"]*)" who may "([^"]*)" "([^"]*)"$`, func(user, action, r string) error {
		if err := w.must(201, "POST", "/api/v1/users", fmt.Sprintf(`{"username":%q,"password":%q}`, w.name(user), userPW)); err != nil {
			return err
		}
		w.users[user] = "Basic " + basic(w.name(user), userPW)
		return w.must(201, "POST", "/api/v1/permissions", fmt.Sprintf(`{"name":%q,"repositories":[%q],
			"grants":[{"user":%q,"actions":[%q]}]}`, w.name(user+"-"+action), w.name(r), w.name(user), action))
	})

	upload := func(node int, path, content, r string) error {
		return w.request(node, "PUT", "/generic/"+w.name(r)+"/"+path, strings.NewReader(content), admin)
	}
	sc.Step(`^the administrator uploaded "([^"]*)" to "([^"]*)"$`, func(path, r string) error {
		return w.must(201, "PUT", "/generic/"+w.name(r)+"/"+path, "content of "+path)
	})
	sc.Step(`^the administrator uploads "([^"]*)" with content "([^"]*)" to "([^"]*)" on node (\d)$`, func(path, content, r string, n int) error {
		if err := upload(n-1, path, content, r); err != nil {
			return err
		}
		if w.code != 201 {
			return fmt.Errorf("upload: %d %s", w.code, w.body)
		}
		return nil
	})
	sc.Step(`^the administrator deletes "([^"]*)" from "([^"]*)" on node (\d)$`, func(path, r string, n int) error {
		return w.request(n-1, "DELETE", "/generic/"+w.name(r)+"/"+path, nil, admin)
	})
	sc.Step(`^"([^"]*)" uploads "([^"]*)" to "([^"]*)"$`, func(user, path, r string) error {
		return w.request(0, "PUT", "/generic/"+w.name(r)+"/"+path, strings.NewReader("x"), w.auth(user))
	})
	sc.Step(`^"([^"]*)" downloads "([^"]*)" from "([^"]*)"$`, func(user, path, r string) error {
		return w.request(1, "GET", "/generic/"+w.name(r)+"/"+path, nil, w.auth(user))
	})
	sc.Step(`^an anonymous client downloads "([^"]*)" from "([^"]*)"$`, func(path, r string) error {
		return w.request(1, "GET", "/generic/"+w.name(r)+"/"+path, nil, nil)
	})
	sc.Step(`^downloading "([^"]*)" from "([^"]*)" on node (\d) returns "([^"]*)"$`, func(path, r string, n int, want string) error {
		if err := w.request(n-1, "GET", "/generic/"+w.name(r)+"/"+path, nil, admin); err != nil {
			return err
		}
		if w.code != 200 || string(w.body) != want {
			return fmt.Errorf("download: %d %q, want %q", w.code, w.body, want)
		}
		return nil
	})
	exists := func(node int, path, r string, want bool) error {
		if err := w.request(node, "HEAD", "/generic/"+w.name(r)+"/"+path, nil, admin); err != nil {
			return err
		}
		if (w.code == 200) != want {
			return fmt.Errorf("HEAD %s in %s: %d, want it to exist: %t", path, r, w.code, want)
		}
		return nil
	}
	sc.Step(`^"([^"]*)" exists in "([^"]*)"$`, func(path, r string) error { return exists(0, path, r, true) })
	sc.Step(`^"([^"]*)" does not exist in "([^"]*)"$`, func(path, r string) error { return exists(0, path, r, false) })
	sc.Step(`^"([^"]*)" does not exist in "([^"]*)" on node (\d)$`, func(path, r string, n int) error { return exists(n-1, path, r, false) })

	sc.Step(`^the request succeeds$`, func() error {
		if w.code < 200 || w.code > 299 {
			return fmt.Errorf("status %d: %s", w.code, w.body)
		}
		return nil
	})
	sc.Step(`^the request is refused with (\d+)$`, func(want int) error {
		if w.code != want {
			return fmt.Errorf("status %d, want %d: %s", w.code, want, w.body)
		}
		return nil
	})
	sc.Step(`^the response names "([^"]*)"$`, func(s string) error {
		if !bytes.Contains(w.body, []byte(s)) {
			return fmt.Errorf("the response does not name %s: %s", s, w.body)
		}
		return nil
	})

	// Vulnerabilities.
	sc.Step(`^an advisory "([^"]*)" of severity "([^"]*)" for npm package "([^"]*)" fixed in "([^"]*)"$`, func(cve, sev, pkg, fixed string) error {
		feed, err := osvZipBytes(osvRecord("GHSA-bdd0-"+strings.ToLower(cve[len(cve)-4:])+"-0000", cve, pkg, sev, fixed))
		if err != nil {
			return err
		}
		return w.must(200, "POST", "/api/v1/vulnerabilities/import?feed=npm", string(feed))
	})
	pkgPath := func(pkg, version string) string { return pkg + "/" + version + "/" + pkg + ".tgz" }
	sc.Step(`^the administrator uploaded npm package "([^"]*)" version "([^"]*)" to "([^"]*)"$`, func(pkg, version, r string) error {
		return w.must(201, "PUT", "/generic/"+w.name(r)+"/"+pkgPath(pkg, version), "content of "+pkg,
			"X-Stashyard-Package", "pkg:npm/"+pkg+"@"+version)
	})
	sc.Step(`^the administrator downloads npm package "([^"]*)" version "([^"]*)" from "([^"]*)"$`, func(pkg, version, r string) error {
		return w.request(1, "GET", "/generic/"+w.name(r)+"/"+pkgPath(pkg, version), nil, admin)
	})
	sc.Step(`^repository "([^"]*)" reports vulnerabilities instead of blocking$`, func(r string) error {
		if err := w.must(200, "GET", "/api/v1/repositories/"+w.name(r), ""); err != nil {
			return err
		}
		var rp map[string]any
		if err := json.Unmarshal(w.body, &rp); err != nil {
			return err
		}
		rp["vulnerabilities"] = map[string]any{"mode": "report-only"}
		b, _ := json.Marshal(rp)
		return w.must(200, "PUT", "/api/v1/repositories/"+w.name(r), string(b))
	})

	// Cleanup.
	age := func(r string, days int, paths ...string) error {
		_, err := w.nodes[0].app.Pool.Exec(context.Background(), `UPDATE artifacts SET updated_at = now() - make_interval(days => $1)
			WHERE path = ANY($2) AND repository_id = (SELECT id FROM repositories WHERE name = $3)`, days, paths, w.name(r))
		return err
	}
	sc.Step(`^"([^"]*)" and "([^"]*)" in "([^"]*)" were last changed (\d+) days ago$`, func(p1, p2, r string, days int) error {
		return age(r, days, p1, p2)
	})
	sc.Step(`^"([^"]*)" in "([^"]*)" was last changed (\d+) days ago$`, func(p, r string, days int) error { return age(r, days, p) })
	sc.Step(`^"([^"]*)" in "([^"]*)" is under legal hold$`, func(p, r string) error {
		return w.must(200, "PUT", "/api/v1/repositories/"+w.name(r)+"/legal-hold?path="+p, "")
	})
	sc.Step(`^the cleanup of "([^"]*)" runs$`, func(r string) error {
		if err := w.must(202, "POST", "/api/v1/repositories/"+w.name(r)+"/cleanup/run", ""); err != nil {
			return err
		}
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			if err := w.must(200, "GET", "/api/v1/repositories/"+w.name(r)+"/cleanup/runs", ""); err != nil {
				return err
			}
			var runs struct{ Runs []struct{ State string } }
			if err := json.Unmarshal(w.body, &runs); err != nil {
				return err
			}
			if len(runs.Runs) > 0 && runs.Runs[0].State != "running" && runs.Runs[0].State != "queued" {
				if runs.Runs[0].State != "succeeded" {
					return fmt.Errorf("cleanup run %s", runs.Runs[0].State)
				}
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
		return errors.New("the cleanup run did not finish")
	})
}
