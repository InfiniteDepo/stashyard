// SPDX-License-Identifier: Apache-2.0

// Command terraform-provider-stashyard is the Stashyard provider for Terraform and OpenTofu. Terraform starts it;
// it is not run by hand (except with -debug, for a debugger).
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/provider"
)

// Generated files: the API models from api/openapi.yaml and the docs. scripts/generate.sh; CI checks they are
// current.
//go:generate ./scripts/generate.sh

// version is set by the release build (-ldflags "-X main.version=...").
var version = "dev"

// Address is the provider's registry address.
const Address = "registry.terraform.io/infinitedepo/stashyard"

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "start the provider in debug mode, for a debugger such as delve")
	flag.Parse()
	err := providerserver.Serve(context.Background(), provider.New(version), providerserver.ServeOpts{
		Address: Address,
		Debug:   debug,
	})
	if err != nil {
		log.Fatal(err)
	}
}
