// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // a box's checksum type
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestVagrantRepository(t *testing.T) {
	upBox := []byte("an upstream box file")
	s1 := sha1.Sum(upBox) //nolint:gosec // as above
	var hits atomic.Int32
	var up *httptest.Server
	provider := func(name, url, sum, typ string) string {
		return fmt.Sprintf(`{"name":%q,"architecture":"amd64","default_architecture":true,"url":%q,"checksum":%q,"checksum_type":%q}`,
			name, url, sum, typ)
	}
	up = httptest.NewServer(servesBinaries(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/vagrant/acme/base":
			_, _ = fmt.Fprintf(w, `{"name":"acme/base","description":"Base","versions":[`+
				`{"version":"2.0.0","status":"active","providers":[%s,%s,%s,%s,%s]},`+
				`{"version":"1.0.0","status":"revoked","providers":[%s]}]}`,
				provider("virtualbox", up.URL+"/files/base.box", sum(upBox), "sha256"),
				provider("libvirt", up.URL+"/files/base.box", hex.EncodeToString(s1[:]), "SHA1"),
				provider("hyperv", up.URL+"/files/base.box", strings.Repeat("0", 64), "sha256"),
				provider("docker", "https://cdn.example.org/base.box", sum(upBox), "sha256"),
				provider("parallels", up.URL+"/files/base.box", "", ""),
				provider("virtualbox", up.URL+"/files/base.box", sum(upBox), "sha256"))
		case "/files/base.box":
			hits.Add(1)
			_, _ = w.Write(upBox)
		case "/api/v2/vagrant/acme/unusable":
			// Nothing this server can serve: never cached in the place of a good copy.
			_, _ = fmt.Fprintf(w, `{"name":"acme/unusable","versions":[{"version":"1.0.0","providers":[%s]}]}`,
				provider("docker", "https://cdn.example.org/base.box", sum(upBox), "sha256"))
		case "/api/v2/vagrant/acme/evil":
			_, _ = fmt.Fprint(w, `{"name":"other/evil","versions":[]}`)
		case "/api/v2/vagrant/corp/web":
			// The upstream also has the locally hosted box: never offered through the virtual repository.
			_, _ = fmt.Fprintf(w, `{"name":"corp/web","versions":[{"version":"9.9.9","providers":[%s]}]}`,
				provider("virtualbox", up.URL+"/files/base.box", sum(upBox), "sha256"))
		default:
			http.NotFound(w, r)
		}
	})))
	defer up.Close()

	n := cluster(t, 1)[0]
	u := n.url
	createRepo(t, u, `{"name":"vag-local","format":"vagrant","kind":"local"}`)
	createRepo(t, u, `{"name":"vag-remote","format":"vagrant","kind":"remote","remote":{"url":"`+up.URL+`"}}`)
	createRepo(t, u, `{"name":"vagrants","format":"vagrant","kind":"virtual","virtual":{"members":["vag-local","vag-remote"],"defaultDeploy":"vag-local"}}`)
	base := u + "/vagrant/vagrants"
	api := base + "/api/v2"

	// vagrant cloud's token check.
	mustDo(t, 401, "GET", api+"/authenticate", "", nil)
	var who struct {
		User struct{ Username string } `json:"user"`
	}
	mustDo(t, 200, "GET", api+"/authenticate", "", admin).json(t, &who)
	if who.User.Username == "" {
		t.Errorf("authenticate = %+v", who)
	}

	// Publish as vagrant cloud publish does: box, version, provider, upload, release.
	mustDo(t, 401, "POST", api+"/boxes", `{"box":{"username":"corp","name":"web"}}`, nil)
	var created struct {
		Tag     string `json:"tag"`
		Created string `json:"created_at"`
	}
	mustDo(t, 200, "POST", api+"/boxes", `{"box":{"username":"corp","name":"web","short_description":"Web"}}`, admin).json(t, &created)
	if created.Tag != "corp/web" || created.Created == "" {
		t.Errorf("created box = %+v", created)
	}
	mustDo(t, 409, "POST", api+"/boxes", `{"box":{"username":"corp","name":"web"}}`, admin)
	mustDo(t, 409, "POST", api+"/boxes", `{"box":{"username":"Corp","name":"WEB"}}`, admin) // names are case-insensitive
	mustDo(t, 401, "POST", api+"/box/corp/web/versions", "not json", nil)                   // refused before the body is read
	mustDo(t, 400, "POST", api+"/boxes", `{"box":{"username":"corp","name":"../x"}}`, admin)
	var org struct {
		Boxes []struct{ Name string } `json:"boxes"`
	}
	mustDo(t, 200, "GET", api+"/user/corp", "", admin).json(t, &org)
	if len(org.Boxes) != 1 || org.Boxes[0].Name != "web" {
		t.Errorf("organization = %+v", org)
	}
	box := api + "/box/corp/web"
	mustDo(t, 200, "POST", box+"/versions", `{"version":{"version":"1.0.0","description":"First"}}`, admin)
	mustDo(t, 409, "POST", box+"/versions", `{"version":{"version":"1.0.0"}}`, admin)
	mustDo(t, 400, "POST", box+"/versions", `{"version":{"version":"one"}}`, admin)
	mustDo(t, 409, "PUT", box+"/version/1.0.0/release", "", admin) // no providers yet
	mustDo(t, 200, "POST", box+"/version/1.0.0/providers", `{"provider":{"name":"virtualbox","architecture":"amd64"}}`, admin)
	var upl struct {
		Path string `json:"upload_path"`
	}
	mustDo(t, 200, "GET", box+"/version/1.0.0/provider/virtualbox/amd64/upload/direct", "", admin).json(t, &upl)
	if !strings.HasPrefix(upl.Path, base+"/upload/") {
		t.Fatalf("upload_path = %q", upl.Path)
	}
	b1 := []byte("box one")
	mustDo(t, 200, "PUT", upl.Path, string(b1), nil) // the URL grants the upload
	mustDo(t, 401, "PUT", upl.Path+"x", string(b1), nil)
	mustDo(t, 200, "PUT", box+"/version/1.0.0/release", "", admin)
	mustDo(t, 200, "PUT", upl.Path, string(b1), nil) // the same file again
	mustDo(t, 409, "PUT", upl.Path, "another box", nil)
	// An unreleased version is not offered.
	mustDo(t, 200, "POST", box+"/versions", `{"version":{"version":"1.1.0"}}`, admin)
	mustDo(t, 200, "POST", box+"/version/1.1.0/providers", `{"provider":{"name":"virtualbox","architecture":"amd64"}}`, admin)

	type metadata struct {
		Name     string `json:"name"`
		Versions []struct {
			Version   string `json:"version"`
			Providers []struct {
				Name         string `json:"name"`
				URL          string `json:"url"`
				Checksum     string `json:"checksum"`
				ChecksumType string `json:"checksum_type"`
				Architecture string `json:"architecture"`
			} `json:"providers"`
		} `json:"versions"`
	}
	var m metadata
	mustDo(t, 200, "GET", api+"/vagrant/corp/web", "", admin).json(t, &m)
	if m.Name != "corp/web" || len(m.Versions) != 1 || m.Versions[0].Version != "1.0.0" || len(m.Versions[0].Providers) != 1 {
		t.Fatalf("metadata = %+v", m)
	}
	p := m.Versions[0].Providers[0]
	if p.URL != base+"/boxes/corp/web/1.0.0/virtualbox/amd64.box" || p.Checksum != sum(b1) || p.ChecksumType != "sha256" || p.Architecture != "amd64" {
		t.Errorf("provider = %+v", p)
	}
	if r := mustDo(t, 200, "GET", p.URL, "", admin); !bytes.Equal(r.body, b1) {
		t.Error("downloaded box differs")
	}

	// The remote: released versions only, box files this server can check, fetched once.
	m = metadata{}
	mustDo(t, 200, "GET", api+"/vagrant/acme/base", "", admin).json(t, &m)
	if len(m.Versions) != 1 || m.Versions[0].Version != "2.0.0" || len(m.Versions[0].Providers) != 3 {
		t.Fatalf("remote metadata = %+v", m)
	}
	for _, p := range m.Versions[0].Providers {
		if !strings.HasPrefix(p.URL, base+"/boxes/acme/base/2.0.0/") {
			t.Errorf("a remote provider not served here: %+v", p)
		}
	}
	for range 2 {
		if r := mustDo(t, 200, "GET", base+"/boxes/acme/base/2.0.0/virtualbox/amd64.box", "", admin); !bytes.Equal(r.body, upBox) {
			t.Error("remote box differs")
		}
	}
	mustDo(t, 200, "GET", base+"/boxes/acme/base/2.0.0/libvirt/amd64.box", "", admin) // checked with SHA-1
	if hits.Load() != 2 {
		t.Errorf("upstream box fetched %d times", hits.Load())
	}
	mustDo(t, 502, "GET", u+"/vagrant/vag-remote/boxes/acme/base/2.0.0/hyperv/amd64.box", "", admin)     // the checksum differs
	mustDo(t, 404, "GET", u+"/vagrant/vag-remote/boxes/acme/base/2.0.0/docker/amd64.box", "", admin)     // not on the upstream's host
	mustDo(t, 404, "GET", u+"/vagrant/vag-remote/boxes/acme/base/2.0.0/parallels/amd64.box", "", admin)  // no checksum
	mustDo(t, 404, "GET", u+"/vagrant/vag-remote/boxes/acme/base/1.0.0/virtualbox/amd64.box", "", admin) // revoked
	mustDo(t, 502, "GET", u+"/vagrant/vag-remote/api/v2/vagrant/acme/evil", "", admin)
	mustDo(t, 502, "GET", u+"/vagrant/vag-remote/api/v2/vagrant/acme/unusable", "", admin)
	mustDo(t, 404, "GET", api+"/vagrant/acme/none", "", admin)
	mustDo(t, 404, "GET", u+"/vagrant/vag-remote/api/v2/box/acme/base", "", admin)

	// The upstream's corp/web is never offered through the virtual repository.
	m = metadata{}
	mustDo(t, 200, "GET", api+"/vagrant/corp/web", "", admin).json(t, &m)
	if len(m.Versions) != 1 {
		t.Errorf("versions of the hosted box = %+v", m)
	}
	mustDo(t, 404, "GET", base+"/boxes/corp/web/9.9.9/virtualbox/amd64.box", "", admin)
	m = metadata{}
	mustDo(t, 200, "GET", api+"/vagrant/CORP/Web", "", admin).json(t, &m) // in any case
	if m.Name != "corp/web" || len(m.Versions) != 1 {
		t.Errorf("versions of the hosted box, named in another case = %+v", m)
	}

	// A path-limited reader sees only what it may read.
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"vagdev","password":"`+userPW+`"}`, admin)
	dev := map[string]string{"Authorization": "Bearer " + newKey(t, u, "vagdev")}
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"vag-dev","repositories":["vagrants","vag-local","vag-remote"],
		"paths":["acme/**"],"grants":[{"user":"vagdev","actions":["read"]}]}`, admin)
	mustDo(t, 403, "GET", api+"/vagrant/corp/web", "", dev)
	mustDo(t, 200, "GET", api+"/vagrant/acme/base", "", dev)
	mustDo(t, 403, "GET", base+"/boxes/corp/web/1.0.0/virtualbox/amd64.box", "", dev)
	mustDo(t, 403, "POST", api+"/boxes", `{"box":{"username":"acme","name":"mine"}}`, dev)

	// Delete a provider, a version and the box.
	mustDo(t, 200, "DELETE", box+"/version/1.1.0/provider/virtualbox/amd64", "", admin)
	mustDo(t, 200, "DELETE", box+"/version/1.1.0", "", admin)
	mustDo(t, 404, "GET", box+"/version/1.1.0", "", admin)
	mustDo(t, 200, "DELETE", box, "", admin)
	mustDo(t, 404, "GET", base+"/boxes/corp/web/1.0.0/virtualbox/amd64.box", "", admin)
	mustDo(t, 404, "GET", u+"/vagrant/vag-local/api/v2/vagrant/corp/web", "", admin)
}
