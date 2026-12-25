// SPDX-License-Identifier: Apache-2.0

// Package all registers every package format. Adding a format means adding one line here (ADR 0007).
package all

import (
	"sync"

	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/formats/ansible"
	"github.com/infinitedepo/stashyard/internal/formats/apk"
	"github.com/infinitedepo/stashyard/internal/formats/apt"
	"github.com/infinitedepo/stashyard/internal/formats/bazel"
	"github.com/infinitedepo/stashyard/internal/formats/cargo"
	"github.com/infinitedepo/stashyard/internal/formats/chef"
	"github.com/infinitedepo/stashyard/internal/formats/cocoapods"
	"github.com/infinitedepo/stashyard/internal/formats/composer"
	"github.com/infinitedepo/stashyard/internal/formats/conan"
	"github.com/infinitedepo/stashyard/internal/formats/conda"
	"github.com/infinitedepo/stashyard/internal/formats/cran"
	"github.com/infinitedepo/stashyard/internal/formats/docker"
	"github.com/infinitedepo/stashyard/internal/formats/generic"
	"github.com/infinitedepo/stashyard/internal/formats/gitlfs"
	"github.com/infinitedepo/stashyard/internal/formats/goproxy"
	"github.com/infinitedepo/stashyard/internal/formats/helm"
	"github.com/infinitedepo/stashyard/internal/formats/hex"
	"github.com/infinitedepo/stashyard/internal/formats/huggingface"
	"github.com/infinitedepo/stashyard/internal/formats/maven"
	"github.com/infinitedepo/stashyard/internal/formats/npm"
	"github.com/infinitedepo/stashyard/internal/formats/nuget"
	"github.com/infinitedepo/stashyard/internal/formats/pub"
	"github.com/infinitedepo/stashyard/internal/formats/puppet"
	"github.com/infinitedepo/stashyard/internal/formats/pypi"
	"github.com/infinitedepo/stashyard/internal/formats/rpm"
	"github.com/infinitedepo/stashyard/internal/formats/rubygems"
	"github.com/infinitedepo/stashyard/internal/formats/swift"
	"github.com/infinitedepo/stashyard/internal/formats/terraform"
	"github.com/infinitedepo/stashyard/internal/formats/vagrant"
)

var once sync.Once

// Register registers all formats. It is safe to call more than once.
func Register() {
	once.Do(func() {
		format.Register(docker.Format{})
		format.Register(generic.Format{})
		format.Register(maven.Format{})
		format.Register(npm.Format{})
		format.Register(pypi.Format{})
		format.Register(rubygems.Format{})
		format.Register(goproxy.Format{})
		format.Register(nuget.Format{})
		format.Register(cargo.Format{})
		format.Register(helm.Format{})
		format.Register(apt.Format{})
		format.Register(apk.Format{})
		format.Register(rpm.Format{})
		format.Register(conda.Format{})
		format.Register(composer.Format{})
		format.Register(terraform.Format{})
		format.Register(conan.Format{})
		format.Register(cocoapods.Format{})
		format.Register(pub.Format{})
		format.Register(swift.Format{})
		format.Register(cran.Format{})
		format.Register(huggingface.Format{})
		format.Register(gitlfs.Format{})
		format.Register(ansible.Format{})
		format.Register(vagrant.Format{})
		format.Register(hex.Format{})
		format.Register(puppet.Format{})
		format.Register(chef.Format{})
		format.Register(bazel.Format{})
	})
}
