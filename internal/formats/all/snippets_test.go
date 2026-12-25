// SPDX-License-Identifier: Apache-2.0

package all_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/formats/all"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const origin = "https://registry.example.org"

func rp(name, f string, kind repo.Kind, anonymousRead bool) *repo.Repository {
	return &repo.Repository{Name: name, Format: f, Kind: kind, AnonymousRead: anonymousRead}
}

// codes is every snippet's code, joined with newlines.
func codes(r *repo.Repository, origin string) string {
	var out []string
	for _, s := range format.Snippets(r, origin) {
		out = append(out, s.Code)
	}
	return strings.Join(out, "\n")
}

func titles(r *repo.Repository, origin string) []string {
	var out []string
	for _, s := range format.Snippets(r, origin) {
		out = append(out, s.Title)
	}
	return out
}

func contains(t *testing.T, s string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("snippets lack %q:\n%s", w, s)
		}
	}
}

func lacks(t *testing.T, s string, unwanted ...string) {
	t.Helper()
	for _, w := range unwanted {
		if strings.Contains(s, w) {
			t.Errorf("snippets contain %q:\n%s", w, s)
		}
	}
}

func TestSnippets(t *testing.T) {
	all.Register()
	t.Run("shows upload snippets only where uploads work", func(t *testing.T) {
		local := rp("libs", "generic", repo.Local, false)
		s := format.Snippets(local, origin)
		if !slices.Contains(titles(local, origin), "Upload a file") {
			t.Error("no upload snippet")
		}
		contains(t, s[0].Code, "https://registry.example.org/generic/libs/")
		if n := len(format.Snippets(rp("libs", "generic", repo.Remote, false), origin)); n != 1 {
			t.Errorf("remote snippets: %d, want 1", n)
		}
	})
	t.Run("configures pip, uv and twine", func(t *testing.T) {
		contains(t, codes(rp("python", "pypi", repo.Virtual, false), "https://registry.example.org:8443"),
			"index-url = https://registry.example.org:8443/pypi/python/simple/",
			"machine registry.example.org login",
			"twine upload --repository-url https://registry.example.org:8443/pypi/python/")
		lacks(t, codes(rp("pypi-org", "pypi", repo.Remote, true), origin), "twine")
	})
	t.Run("configures the go command", func(t *testing.T) {
		all := codes(rp("gomods", "go", repo.Virtual, false), "https://registry.example.org:8443")
		contains(t, all, "go env -w GOPROXY=https://registry.example.org:8443/go/gomods", "machine registry.example.org login")
		lacks(t, all, "curl")
		contains(t, codes(rp("go-local", "go", repo.Local, false), origin),
			"-T module.zip https://registry.example.org/go/go-local/example.org/private/mod/@v/v1.0.0.zip")
	})
	t.Run("configures helm", func(t *testing.T) {
		contains(t, codes(rp("charts", "helm", repo.Virtual, false), origin),
			"helm repo add stashyard https://registry.example.org/helm/charts",
			"https://registry.example.org/helm/charts/api/charts")
		lacks(t, codes(rp("jetstack", "helm", repo.Remote, true), origin), "api/charts")
	})
	t.Run("configures rpm", func(t *testing.T) {
		contains(t, codes(rp("rpms", "rpm", repo.Virtual, false), origin),
			"https://registry.example.org/rpm/rpms/repodata/repomd.xml.key",
			"baseurl=https://registry.example.org/rpm/rpms/",
			"username=$USER",
			"repo_gpgcheck=1",
			"https://registry.example.org/rpm/rpms/el9/my-package-1.0-1.x86_64.rpm")
		remote := codes(rp("rocky", "rpm", repo.Remote, true), origin)
		lacks(t, remote, "repomd.xml.key", "username=")
		contains(t, remote, "gpgcheck=1")
	})
	t.Run("configures composer", func(t *testing.T) {
		contains(t, codes(rp("php", "composer", repo.Virtual, false), origin),
			`{"type": "composer", "url": "https://registry.example.org/composer/php"}`,
			`{"packagist.org": false}`,
			"composer config --global http-basic.registry.example.org",
			"composer audit",
			"https://registry.example.org/composer/php/my-package-1.0.0.zip")
		lacks(t, codes(rp("packagist", "composer", repo.Remote, true), origin), "http-basic", "my-package-1.0.0.zip")
	})
	t.Run("configures conan", func(t *testing.T) {
		contains(t, codes(rp("conans", "conan", repo.Virtual, false), origin),
			"conan remote add stash https://registry.example.org/conan/conans",
			`conan remote login stash "$USER" -p "$API_KEY"`,
			`conan upload "hello/1.0" -r stash -c`)
		lacks(t, codes(rp("center", "conan", repo.Remote, true), origin), "remote login", "conan upload")
	})
	t.Run("configures huggingface", func(t *testing.T) {
		contains(t, codes(rp("hfs", "huggingface", repo.Virtual, false), origin),
			"export HF_ENDPOINT=https://registry.example.org/huggingface/hfs",
			`export HF_TOKEN="$API_KEY"`,
			"HF_HUB_DISABLE_XET=1 hf upload my-org/my-model ./my-model .")
		lacks(t, codes(rp("hf-remote", "huggingface", repo.Remote, true), origin), "HF_TOKEN", "hf upload")
	})
	t.Run("configures ansible", func(t *testing.T) {
		contains(t, codes(rp("ansibles", "ansible", repo.Virtual, false), origin),
			"url = https://registry.example.org/ansible/ansibles/",
			"token = <your API key>",
			"ansible-galaxy collection publish")
		lacks(t, codes(rp("ansible-remote", "ansible", repo.Remote, true), origin), "token =", "collection publish")
	})
	t.Run("configures puppet", func(t *testing.T) {
		contains(t, codes(rp("puppets", "puppet", repo.Virtual, false), origin),
			"puppet config set module_repository https://registry.example.org/puppet/puppets --section main",
			"puppet config set forge_authorization 'Bearer <your API key>' --section main",
			"baseurl: 'https://registry.example.org/puppet/puppets'",
			`curl -f -u "$USER:$API_KEY" -F file=@pkg/my_org-my_module-1.0.0.tar.gz https://registry.example.org/puppet/puppets/v3/releases`)
		lacks(t, codes(rp("puppet-remote", "puppet", repo.Remote, true), origin), "authorization", "v3/releases")
	})
	t.Run("configures chef", func(t *testing.T) {
		contains(t, codes(rp("chefs", "chef", repo.Virtual, false), origin),
			`source({ artifactory: "https://registry.example.org/chef/chefs" }, api_key: ENV["STASHYARD_API_KEY"])`,
			"export STASHYARD_API_KEY=<your API key>\nberks install",
			"knife supermarket search apt -m https://<user>:<your API key>@registry.example.org/chef/chefs",
			`curl -f -u "$USER:$API_KEY" -F tarball=@my_cookbook.tgz -F 'cookbook={"category":"Other"}' https://registry.example.org/chef/chefs/api/v1/cookbooks`)
		remote := codes(rp("chef-remote", "chef", repo.Remote, true), origin)
		contains(t, remote, `source "https://registry.example.org/chef/chef-remote"`,
			"knife supermarket show apt -m https://registry.example.org/chef/chef-remote")
		lacks(t, remote, "api_key", "API key", "api/v1/cookbooks")
	})
	t.Run("configures bazel", func(t *testing.T) {
		contains(t, codes(rp("bazels", "bazel", repo.Virtual, false), origin),
			"common --registry=https://registry.example.org/bazel/bazels\ncommon --registry=https://bcr.bazel.build",
			"machine registry.example.org\nlogin <user>\npassword <your API key>",
			`bazel_dep(name = "rules_foo", version = "1.0.0")`,
			`curl -f -u "$USER:$API_KEY" -F file=@my_module-1.0.0.tar.gz https://registry.example.org/bazel/bazels/api/modules`)
		remote := codes(rp("bazel-remote", "bazel", repo.Remote, true), origin)
		contains(t, remote, "common --registry=https://registry.example.org/bazel/bazel-remote")
		lacks(t, remote, "machine", "api/modules")
	})
	t.Run("configures vagrant", func(t *testing.T) {
		contains(t, codes(rp("vagrants", "vagrant", repo.Virtual, false), origin),
			"export VAGRANT_SERVER_URL=https://registry.example.org/vagrant/vagrants",
			"VAGRANT_CLOUD_TOKEN=<your API key>",
			"vagrant cloud publish")
		remote := codes(rp("vagrant-remote", "vagrant", repo.Remote, true), origin)
		contains(t, remote, "vagrant box add")
		lacks(t, remote, "VAGRANT_CLOUD_TOKEN", "cloud publish")
	})
	t.Run("configures gitlfs", func(t *testing.T) {
		contains(t, codes(rp("lfs", "gitlfs", repo.Virtual, false), origin),
			"git config -f .lfsconfig lfs.url https://registry.example.org/gitlfs/lfs",
			`protocol=https\nhost=registry.example.org\n`,
			"git lfs lock model.bin")
		remote := codes(rp("lfs-remote", "gitlfs", repo.Remote, true), origin)
		lacks(t, remote, "git credential", "git lfs lock")
		contains(t, remote, "git lfs pull")
	})
	t.Run("configures cran", func(t *testing.T) {
		contains(t, codes(rp("crans", "cran", repo.Virtual, false), origin),
			`options(repos = c(stashyard = "https://$USER:$API_KEY@registry.example.org/cran/crans"))`,
			`curl -f -u "$USER:$API_KEY" -T mypackage_1.0.0.tar.gz https://registry.example.org/cran/crans/src/contrib/mypackage_1.0.0.tar.gz`)
		remote := codes(rp("cran-remote", "cran", repo.Remote, true), origin)
		contains(t, remote, `options(repos = c(stashyard = "https://registry.example.org/cran/cran-remote"))`)
		lacks(t, remote, "curl")
	})
	t.Run("configures swift", func(t *testing.T) {
		contains(t, codes(rp("swifts", "swift", repo.Virtual, false), origin),
			`swift package-registry login https://registry.example.org/swift/swifts --token "$API_KEY"`,
			"swift package-registry set https://registry.example.org/swift/swifts",
			"swift package-registry publish mona.LinkedList 1.0.0 --url https://registry.example.org/swift/swifts")
		lacks(t, codes(rp("github", "swift", repo.Remote, true), origin), "login", "publish")
	})
	t.Run("configures pub", func(t *testing.T) {
		contains(t, codes(rp("pubs", "pub", repo.Virtual, false), origin),
			`echo "$API_KEY" | dart pub token add https://registry.example.org/pub/pubs`,
			"export PUB_HOSTED_URL=https://registry.example.org/pub/pubs",
			"publish_to: https://registry.example.org/pub/pubs")
		lacks(t, codes(rp("pubdev", "pub", repo.Remote, true), origin), "token add", "publish_to")
	})
	t.Run("configures cocoapods", func(t *testing.T) {
		contains(t, codes(rp("pods", "cocoapods", repo.Virtual, false), origin),
			"machine registry.example.org login",
			"source 'https://registry.example.org/cocoapods/pods/'",
			"https://registry.example.org/cocoapods/pods/pods/MyPod/1.0.0/MyPod-1.0.0.tar.gz")
		lacks(t, codes(rp("trunk", "cocoapods", repo.Remote, true), origin), ".netrc", "MyPod-1.0.0.tar.gz")
	})
	t.Run("configures terraform", func(t *testing.T) {
		contains(t, codes(rp("tf", "terraform", repo.Virtual, false), origin),
			`credentials "registry.example.org"`,
			"machine registry.example.org login $USER",
			`source  = "registry.example.org/tf__example-org/app/aws"`,
			`url = "https://registry.example.org/terraform/tf/providers/"`,
			"https://registry.example.org/terraform/tf/modules/example-org/app/aws/1.0.0.tar.gz",
			"https://registry.example.org/terraform/tf/providers/registry.example.org/example-org/widget/terraform-provider-widget_1.0.0_linux_amd64.zip")
		lacks(t, codes(rp("hashicorp", "terraform", repo.Remote, true), origin), "credentials", "1.0.0.tar.gz")
	})
	t.Run("configures conda", func(t *testing.T) {
		contains(t, codes(rp("condas", "conda", repo.Virtual, false), origin),
			"conda config --add channels https://$USER:$API_KEY@registry.example.org/conda/condas",
			"https://registry.example.org/conda/condas/my-package-1.0-0.conda")
		remote := codes(rp("conda-forge", "conda", repo.Remote, true), origin)
		contains(t, remote, "-c https://registry.example.org/conda/conda-forge")
		lacks(t, remote, "$API_KEY")
	})
	t.Run("configures apk", func(t *testing.T) {
		contains(t, codes(rp("alpine", "apk", repo.Virtual, false), origin),
			"-o /etc/apk/keys/stashyard-alpine.rsa.pub https://registry.example.org/apk/alpine/keys/stashyard-alpine.rsa.pub",
			"https://$USER:$API_KEY@registry.example.org/apk/alpine/v3.20/main",
			"https://registry.example.org/apk/alpine/v3.20/main/my-package-1.0-r0.apk")
		remote := codes(rp("alpine-cache", "apk", repo.Remote, true), origin)
		lacks(t, remote, "/keys/", "curl -f -u")
		contains(t, remote, `echo "https://registry.example.org/apk/alpine-cache/v3.20/main"`)
	})
	t.Run("configures apt", func(t *testing.T) {
		contains(t, codes(rp("debian", "apt", repo.Virtual, false), origin),
			"https://registry.example.org/apt/debian/key.gpg",
			"[signed-by=/etc/apt/keyrings/stashyard.gpg] https://registry.example.org/apt/debian bookworm main",
			"machine registry.example.org/apt/debian/",
			"https://registry.example.org/apt/debian/upload/bookworm/main/my-package_1.0_amd64.deb")
		lacks(t, codes(rp("debian-cache", "apt", repo.Remote, true), origin), "key.gpg", "upload")
	})
	t.Run("configures cargo", func(t *testing.T) {
		contains(t, codes(rp("crates", "cargo", repo.Virtual, false), origin),
			`index = "sparse+https://registry.example.org/cargo/crates/index/"`,
			`replace-with = "stashyard"`,
			"cargo publish --registry stashyard")
		lacks(t, codes(rp("crates-io", "cargo", repo.Remote, true), origin), "publish")
	})
	t.Run("configures dotnet", func(t *testing.T) {
		contains(t, codes(rp("nugets", "nuget", repo.Virtual, false), origin),
			"dotnet nuget add source https://registry.example.org/nuget/nugets/v3/index.json",
			"dotnet nuget push MyLib.1.0.0.nupkg --source stashyard")
		lacks(t, codes(rp("nuget-org", "nuget", repo.Remote, true), origin), "push")
	})
	t.Run("configures Bundler and gem", func(t *testing.T) {
		contains(t, codes(rp("gems", "rubygems", repo.Virtual, false), origin),
			`source "https://registry.example.org/rubygems/gems/"`,
			"gem sources --clear-all --add https://$USER:$API_KEY@registry.example.org/rubygems/gems/",
			"gem push --host https://registry.example.org/rubygems/gems my_gem")
		lacks(t, codes(rp("rubygems-org", "rubygems", repo.Remote, true), origin), "gem push")
	})
	t.Run("configures Maven and Gradle", func(t *testing.T) {
		contains(t, codes(rp("maven", "maven", repo.Virtual, false), origin),
			"<url>https://registry.example.org/maven/maven/</url>",
			"<mirrorOf>*</mirrorOf>",
			`url = uri("https://registry.example.org/maven/maven/")`,
			"<distributionManagement>")
		lacks(t, codes(rp("central", "maven", repo.Remote, true), origin), "distributionManagement", "credentials")
	})
	t.Run("configures npm with the registry URL and an API key", func(t *testing.T) {
		pkgs := rp("npm-local", "npm", repo.Local, false)
		if got, want := format.Snippets(pkgs, origin)[0].Code, "registry=https://registry.example.org/npm/npm-local/\n"+
			"//registry.example.org/npm/npm-local/:_authToken=${STASHYARD_API_KEY}\n"; got != want {
			t.Errorf("got %q, want %q", got, want)
		}
		contains(t, codes(pkgs, origin), "npm publish")
		lacks(t, codes(rp("npm-local", "npm", repo.Remote, false), origin), "npm publish")
	})
	t.Run("uses registry names for container images", func(t *testing.T) {
		images := rp("containers", "docker", repo.Local, false)
		if got := format.Snippets(images, origin)[0].Code; got != "docker login registry.example.org" {
			t.Errorf("got %q", got)
		}
		contains(t, codes(images, origin), "docker push registry.example.org/containers/team/app:1.0")
		const allow = "Allow this plain-HTTP registry (Docker daemon.json)"
		if slices.Contains(titles(images, origin), allow) {
			t.Error("https registry told to allow plain HTTP")
		}
		remote := rp("containers", "docker", repo.Remote, false)
		lacks(t, codes(remote, "http://192.0.2.10:8080"), "docker push")
		s := format.Snippets(remote, "http://192.0.2.10:8080")
		contains(t, s[len(s)-1].Code, `"192.0.2.10:8080"`)
		if slices.Contains(titles(images, "http://localhost:8080"), allow) {
			t.Error("loopback registry told to allow plain HTTP")
		}
	})
}

// TestEveryFormatHasSnippets keeps the Set me up page useful for every format.
func TestEveryFormatHasSnippets(t *testing.T) {
	all.Register()
	for _, f := range format.All() {
		if _, ok := f.(format.Snippeter); !ok {
			t.Errorf("format %s has no Set me up snippets", f.Name())
		}
	}
}

// TestHexRemoteSnippets: a Hex remote that needs credentials is a trusted mirror whose key mix sends itself (Hex 2.8
// sends nothing to a HEX_MIRROR mirror, and would trade the key for an OAuth token at hex.pm); one anyone may read
// is a plain HEX_MIRROR.
func TestHexRemoteSnippets(t *testing.T) {
	const origin = "https://registry.example.org"
	priv := codes(rp("hexpm-remote", "hex", repo.Remote, false), origin)
	contains(t, priv, "export HEX_TRUSTED_MIRROR="+origin+"/hex/hexpm-remote\n",
		"mix hex.repo set hexpm --auth-key $API_KEY --no-oauth-exchange\nmix deps.get",
		"mix hex.repo set hexpm --url "+origin+"/hex/hexpm-remote --auth-key $API_KEY --no-oauth-exchange")
	lacks(t, priv, "HEX_MIRROR=", "$API_KEY@")
	pub := codes(rp("hexpm-remote", "hex", repo.Remote, true), origin)
	contains(t, pub, "export HEX_MIRROR="+origin+"/hex/hexpm-remote\nmix deps.get")
	lacks(t, pub, "HEX_TRUSTED_MIRROR", "--auth-key")
}
