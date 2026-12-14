# SPDX-License-Identifier: Apache-2.0

# GitHub Actions jobs of example-org/example-repo on main get a 30-minute key of ci-publisher.
resource "stashyard_ci_trust" "github" {
  name     = "github-main"
  issuer   = "https://token.actions.githubusercontent.com"
  audience = "https://registry.example.org"
  claims = {
    repository = "example-org/example-repo"
    ref        = "refs/heads/main"
  }
  service_account = "ci-publisher"
  repositories    = ["npm-local"]
  token_lifetime  = "30m"
}
