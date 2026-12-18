// SPDX-License-Identifier: Apache-2.0

//go:build live

package live

import (
	"flag"
	"os"
	"slices"
	"strings"
	"testing"
)

// updatePins makes TestPins fetch every pinned checksum from its upstream and rewrite packages.json.
var updatePins = flag.Bool("update", false, "TestPins: fetch the pinned checksums from the upstreams and rewrite packages.json")

// TestPins checks packages.json's pins without the network: every pull-request package of a format that pins its
// checksum has a pin, and no entry has a pin its format does not compare. With -update it asks each upstream instead,
// for every pull-request or already pinned package, and rewrites the pins:
//
//	go test -tags live -count=1 -run TestPins ./test/live -update
//
// The upstreams are asked over https, with retries (upstreamRetrier), and without credentials; a pin that changes
// is logged, since a release that is re-published is what the nightly run catches.
func TestPins(t *testing.T) {
	all := allFormats(t, loadPackages(t))
	names := make([]string, 0, len(all))
	for name := range all {
		names = append(names, name)
	}
	slices.Sort(names)
	var updates []pinUpdate
	for _, name := range names {
		e := all[name]
		for _, p := range e.pkgs {
			for _, field := range pinFields {
				if field != e.f.pin && p.sum(field) != "" {
					t.Errorf("%s %s@%s: a %s pin, but %s verifies %q", name, p.Name, p.Version, field, name, e.f.pin)
				}
			}
			if e.f.pin == "" || !p.PR && p.sum(e.f.pin) == "" {
				continue
			}
			if !*updatePins {
				if p.sum(e.f.pin) == "" {
					t.Errorf("%s %s@%s: a pull-request package without its %s pin: run %s", name, p.Name, p.Version, e.f.pin, refreshPins)
				}
				continue
			}
			t.Run(name+"/"+p.Name+"@"+p.Version, func(t *testing.T) {
				watchdog(t, stepTimeout)
				sum := e.f.upstreamSum(t, p)
				if old := p.sum(e.f.pin); old != "" && old != sum {
					t.Logf("%s %s@%s: the upstream's %s changed from %s to %s: was the release re-published?", name, p.Name, p.Version, e.f.pin, old, sum)
				}
				updates = append(updates, pinUpdate{Format: name, Name: p.Name, Version: p.Version, Classifier: p.Classifier, Field: e.f.pin, Sum: sum})
			})
		}
	}
	if !*updatePins || t.Failed() {
		return
	}
	src, err := os.ReadFile("packages.json")
	if err != nil {
		t.Fatal(err)
	}
	out, err := rewritePins(src, updates)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("packages.json", out, 0o644); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, u := range updates {
		lines = append(lines, u.Format+" "+u.Name+"@"+u.Version+" "+u.Field+" "+u.Sum)
	}
	t.Logf("packages.json pins:\n%s", strings.Join(lines, "\n"))
}
