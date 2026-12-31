// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/iam"
)

const adminUsage = `Usage: stashyard admin <command> [flags] [args]

Commands (through the REST API, as the signed-in user or -token):
` + exportUsage + reposUsage + ciTrustUsage + artifactoryImportUsage + `  users list
  users get <name>
  users create <name> [-admin] [-password-stdin] [-service -owner-group <group>] [-display-name <n>] [-email <e>]
  users disable <name> | enable <name> | delete <name>
  users permissions <name>        Effective permissions of a user and the grants behind them
  groups list | get <name> | delete <name>
  groups put <name> [-members a,b] [-external-names x,y] [-description d] [-token-max-lifetime 90d]
                                  [-token-default-lifetime 30d]
  permissions list | get <name> | delete <name>
  permissions put -f <target.json|yaml>
  tokens list [-owner <user>] [-expiring-within 30d] [-q <name>]   Every key (admin)
  tokens list -service-account <account>   Keys of a service account (members of its owner group, or admins)
  tokens create -name <n> [-service-account <account>] [-repositories a,b] [-read-only] [-expires-in 90d | -never-expires]
                                  Create a key, yours or a service account's; prints the secret once
  tokens rotate <id>              Replace a key's secret and renew its expiry (a key rotating itself keeps it); prints the new secret once
  tokens revoke <id>
  scim tokens                     SCIM provisioning tokens (docs/how-to/scim.md)
  scim create-token -provider <oidc|saml provider> [-name <n>]   Prints the secret once
  scim rotate-token <id>          A new token for the same provider; the old one works until deleted
  scim delete-token <id>
  scim link-group <group> -provider <p> -display-name <SCIM displayName>   Let the provider's SCIM client manage
                                  the members of an existing group
  scim unlink-group <group>
  replication status              The replication feed, and how far each peer site has read it (docs/replication.md)
  replication peers | get-peer <name> | delete-peer <name>   Peer sites replicating repositories homed here
  replication create-peer <name> [-description d] [-peer-url u -key-file f [-ca-cert-file f] [-cert-sha256 h]] [-link-key-file f]
                                  A peer replicating from here gets a link key, printed once: enter it at the peer.
                                  For a peer this site replicates from, give its url, the replication key it made
                                  for this site, and the link key it showed
  replication update-peer <name> [-description d] [-peer-url u] [-key-file f] [-ca-cert-file f] [-cert-sha256 h] [-link-key-file f]
                                  Change what is given; -peer-url "" removes the connection
  replication link-key <peer> [-link-key-file f]   Without a file: make a new link key (the next one, if the peer
                                  has one) and print it once; with: store the key the peer showed
  replication finish-link-key <peer>   End a rotation: the next link key becomes the current one
  replication replicas | get-replica <repository>   Repositories replicated here from their home sites
  replication resync | retry | pause | resume <repository>   Copy the home's snapshot again; retry a stalled
                                  replica now; stop or start pulling
  replication homes | get-home <repository>   Repositories homed here that replicate, with their epoch and fence
  replication fence <repository> [-peer p]   Make a repository homed here read-only (its epoch goes up) to
                                  promote the replica of it at peer site p (needed if it grants several) in its
                                  place (docs/replication-runbook.md)
  replication unfence <repository> -force [-cancel-pending epoch]   Make it writable again; only if no
                                  replica was promoted meanwhile. -cancel-pending cancels a promotion a peer told
                                  of and never confirmed, once it is old enough (docs/replication-runbook.md)
  replication promote <repository> [-force] [-peers p1,p2]   Make a replica the home of its repository. Without
                                  -force, its home must be fenced and every change up to the fence applied here;
                                  -force is for a home site that is lost (its later writes become divergence)
  replication demote <repository> -peer <new home> [-home-repository r] [-include p]... [-exclude p]... [-force
                                  [-home-epoch n]]
                                  Make a repository homed here a replica of the site promoted in its place; its
                                  writes that site never had are listed as divergence
  replication divergence [-repository r] [-status open|resolved|kept|all] [-reason r] [-limit n]
  replication get-divergence <id>
  replication resolve <id> home|replica|discard   Take the home's version, keep the replica's, or close the entry
  replication keys <peer>         A peer's replication keys
  replication create-key <peer> [-name n] [-expires-in 90d]   A key for the peer to pull with; prints the secret once
  replication revoke-key <peer> <id>
  audit [-actor <a>] [-action <a>] [-since <RFC3339>] [-format json|csv|jsonl]
  vuln status                     Advisory feeds, database generation and the global policy
  vuln refresh                    Refresh the advisory feeds now
  vuln import -feed <ecosystem> -f <all.zip>   Import an OSV export (air-gapped installs)
  vuln import -feed Trivy -f <db.tar.gz>       Import the Trivy DB (air-gapped installs)
  vuln advisory <id>              An advisory by id or alias
  vuln package <purl>             Known vulnerabilities of a package version
  vuln check <repository> <path>  Evaluate a stored artifact against the repository's policy
  vuln exceptions list [-expired]
  vuln exceptions create -repository <r|*> (-package <purl> [-versions <constraint>] | -digest <sha256:...>)
                         -advisories <id,...|*> [-rules license,min-age,content-scan,malicious] -reason <text> -expires <30d>
  vuln exceptions get <id> | delete <id>
  vuln report <repository> [-failed] [-package <purl>] [-format json|csv]
  vuln sbom <repository> [-format cyclonedx|spdx] [-package <purl[@version]> | -path <artifact>]
  cleanup preview <repository> [-f draft-policy.json] [-limit N]   Dry run: what the next run deletes
  cleanup run <repository>        Run the repository's cleanup policy now
  cleanup runs <repository>       Recent runs
  cleanup trash list <repository> [-prefix p]
  cleanup trash restore <repository> (-ids 1,2 | -prefix p | -all)
  cleanup trash purge <repository> [-ids 1]   Delete trash entries now (all without -ids)
  cleanup hold <repository> <path> | release <repository> <path>   Legal hold

Break-glass (directly against the database, using the node configuration):
  reset-password <user>           Set a local user's password (read from stdin), enable it and make it an admin
  rewrap [-dry-run] [-batch-size N]   Move every stored secret to the current master key (secrets.key); with
                                  -dry-run, only report what is sealed with which key
  key-id                          Print the ID of a master key read from stdin
  derivation-key                  Print the derivation key (for secrets.derivationKey) of a master key read from stdin

Client commands take -url and -token (env STASHYARD_URL, STASHYARD_TOKEN), defaulting to ` + "`stashyard login`" + `.
`

func admin(ctx context.Context, args []string, stdout, stderr io.Writer, lookup config.LookupEnv) error {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stdout, adminUsage)
		return errors.New("missing command")
	}
	resource, rest := args[0], args[1:] //nolint:gosec // G602: len(args) > 0 is checked above.
	switch resource {
	case "help", "-h", "--help":
		_, _ = fmt.Fprint(stdout, adminUsage)
		return nil
	case "reset-password":
		return resetPassword(ctx, rest, stdout, stderr, lookup)
	case "rewrap":
		return adminRewrap(ctx, rest, stdout, stderr, lookup)
	case "key-id":
		return adminKeyID(rest, stdout, stderr)
	case "derivation-key":
		return adminDerivationKey(rest, stdout, stderr)
	case "repos":
		return adminRepos(ctx, rest, stdout, stderr, lookup)
	case "ci-trust":
		return adminCITrust(ctx, rest, stdout, stderr, lookup)
	case "export":
		return adminExport(ctx, rest, stdout, stderr, lookup)
	case "import":
		return apply(ctx, rest, stdout, stderr, lookup)
	case "artifactory-import":
		return adminArtifactoryImport(ctx, rest, stdout, stderr, lookup)
	}
	if resource == "vuln" && len(rest) > 1 && rest[0] == "exceptions" {
		rest = append([]string{"exceptions " + rest[1]}, rest[2:]...)
	}
	if resource == "cleanup" && len(rest) > 1 && rest[0] == "trash" {
		rest = append([]string{"trash " + rest[1]}, rest[2:]...)
	}
	verb := ""
	if resource != "audit" {
		if len(rest) == 0 {
			return fmt.Errorf("usage: stashyard admin %s <verb>; see stashyard admin help", resource)
		}
		verb, rest = rest[0], rest[1:] //nolint:gosec // G602: len(rest) > 0 is checked above.
	}
	fs := flag.NewFlagSet("admin "+resource+" "+verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := addClientFlags(fs)
	var (
		isAdmin       = fs.Bool("admin", false, "users create: make the user an admin")
		pwStdin       = fs.Bool("password-stdin", false, "users create: read the password from stdin")
		service       = fs.Bool("service", false, "users create: create a service account")
		ownerGroup    = fs.String("owner-group", "", "users create: the group owning the service account")
		displayName   = fs.String("display-name", "", "users create: display name; scim link-group: the SCIM group's displayName")
		provider      = fs.String("provider", "", "scim create-token, scim link-group: the OIDC or SAML provider")
		email         = fs.String("email", "", "users create: email address")
		members       = fs.String("members", "", "groups put: comma-separated usernames")
		externalNames = fs.String("external-names", "", "groups put: comma-separated SSO group names or ids")
		description   = fs.String("description", "", "groups put, replication create-peer, update-peer: description")
		peerURL       = fs.String("peer-url", "", "replication create-peer, update-peer: the base URL of a peer this site replicates from")
		keyFile       = fs.String("key-file", "", "replication create-peer, update-peer: file with the replication key (syr_...) the peer made for this site")
		caCertFile    = fs.String("ca-cert-file", "", "replication create-peer, update-peer: PEM file with the certificate to trust for the peer's url instead of the system's roots: its self-signed certificate (with the url's host name as a subject alternative name) or its CA")
		certSHA256    = fs.String("cert-sha256", "", "replication create-peer, update-peer: SHA-256 (hex) of the TLS certificate the peer's url must present")
		linkKeyFile   = fs.String("link-key-file", "", "replication create-peer, update-peer, link-key: file with the link key the peer showed")
		maxLifetime   = fs.String("token-max-lifetime", "", "groups put: maximum API key lifetime for members, e.g. 730d")
		defLifetime   = fs.String("token-default-lifetime", "", "groups put: default API key lifetime for members, e.g. 90d")
		file          = fs.String("f", "", "permissions put: JSON or YAML file with the permission target; vuln import: the OSV export zip, or the Trivy DB's db.tar.gz")
		owner         = fs.String("owner", "", "tokens list: only keys of this user")
		saName        = fs.String("service-account", "", "tokens list, tokens create: the service account whose keys to list or create")
		tokenName     = fs.String("name", "", "tokens create: what uses the key, e.g. ci-builds; scim create-token, replication create-key: the token's or key's name")
		repoList      = fs.String("repositories", "", "tokens create: comma-separated repositories the key is limited to")
		readOnly      = fs.Bool("read-only", false, "tokens create: the key can only read")
		expiresIn     = fs.String("expires-in", "", "tokens create: lifetime, e.g. 90d; default: the server's; replication create-key: lifetime, default none")
		neverExpires  = fs.Bool("never-expires", false, "tokens create: a key that does not expire, if the policy allows it")
		expiring      = fs.String("expiring-within", "", "tokens list: only keys expiring within this duration, e.g. 30d")
		query         = fs.String("q", "", "tokens list: name contains")
		actor         = fs.String("actor", "", "audit: only this actor")
		action        = fs.String("action", "", "audit: only this action or action prefix, e.g. token")
		since         = fs.String("since", "", "audit: entries at or after this RFC 3339 time")
		format        = fs.String("format", "", "audit: json, csv or jsonl; vuln report: json or csv; vuln sbom: cyclonedx or spdx")
		feed          = fs.String("feed", "", "vuln import: the ecosystem of the export, e.g. npm, or Trivy for the Trivy DB")
		expired       = fs.Bool("expired", false, "vuln exceptions list: include expired exceptions")
		repository    = fs.String("repository", "", "vuln exceptions create: the repository, or * for all (admin); replication divergence: only this repository")
		pkg           = fs.String("package", "", "vuln exceptions create: package URL without a version; vuln report, vuln sbom: only this package (or version, with @)")
		artifactPath  = fs.String("path", "", "vuln sbom: only this artifact")
		versions      = fs.String("versions", "", "vuln exceptions create: version constraint, e.g. \"<4.17.21\"")
		digest        = fs.String("digest", "", "vuln exceptions create: artifact digest instead of a package")
		advisories    = fs.String("advisories", "", "vuln exceptions create: comma-separated advisory ids, or *")
		rules         = fs.String("rules", "", "vuln exceptions create: comma-separated policy rules to waive (license, min-age, content-scan, or malicious: admins only)")
		reason        = fs.String("reason", "", "vuln exceptions create: why the risk is accepted; replication divergence: only this reason")
		expires       = fs.String("expires", "30d", "vuln exceptions create: lifetime, e.g. 30d")
		failedOnly    = fs.Bool("failed", false, "vuln report: only artifacts failing the policy")
		limit         = fs.Int("limit", 0, "cleanup preview: list at most this many artifacts; replication divergence: at most this many entries")
		prefix        = fs.String("prefix", "", "cleanup trash: only paths under this prefix")
		ids           = fs.String("ids", "", "cleanup trash: comma-separated trash entry ids")
		all           = fs.Bool("all", false, "cleanup trash restore: restore every entry")
		force         = fs.Bool("force", false, "replication promote: without checking the home (it is lost); unfence: confirm; demote: even if the writes the new home lacks cannot all be listed")
		peerName      = fs.String("peer", "", "replication fence: the peer site whose replica is to be promoted (default: the only one granted); demote: the peer site promoted in this site's place")
		homeRepo      = fs.String("home-repository", "", "replication demote: the repository's name at the new home (default: the same)")
		peerList      = fs.String("peers", "", "replication promote: comma-separated peer sites the promoted repository grants (default: its old home)")
		divStatus     = fs.String("status", "", "replication divergence: open (default), resolved, kept or all")
		homeEpoch     = fs.Int64("home-epoch", 0, "replication demote -force: the new home's epoch for the repository (its get-home shows it), if it cannot be asked (if it can, it must match). Never guess it high: the replica would refuse the new home's real epoch until promoted and demoted again")
		cancelPending = fs.Int64("cancel-pending", 0, "replication unfence: cancel the pending promotion at this epoch (get-home shows it); only once the peer is known not to have promoted")
		include       listFlag
		exclude       listFlag
	)
	fs.Var(&include, "include", "replication demote: a path pattern the replica replicates (repeatable; default: everything)")
	fs.Var(&exclude, "exclude", "replication demote: a path pattern the replica leaves out (repeatable)")
	// Accept flags after positional arguments too, as in "vuln report libs -format csv".
	var positional []string
	for {
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if err := fs.Parse(append([]string{"--"}, positional...)); err != nil {
		return err
	}
	c, err := cf.client(lookup)
	if err != nil {
		return err
	}
	arg := func() (string, error) {
		if fs.NArg() != 1 {
			return "", fmt.Errorf("stashyard admin %s %s needs exactly one name", resource, verb)
		}
		return url.PathEscape(fs.Arg(0)), nil
	}
	show := func(method, path string, body any) error {
		var out any
		if err := c.do(ctx, method, path, body, &out, nil); err != nil {
			return err
		}
		if out == nil {
			return nil
		}
		return printJSON(stdout, out)
	}
	split := func(s string) []string {
		out := []string{}
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}

	switch resource + " " + verb {
	case "users list":
		return show("GET", "/api/v1/users", nil)
	case "users get", "users permissions", "users disable", "users enable", "users delete":
		name, err := arg()
		if err != nil {
			return err
		}
		switch verb {
		case "get":
			return show("GET", "/api/v1/users/"+name, nil)
		case "permissions":
			return show("GET", "/api/v1/users/"+name+"/permissions", nil)
		case "disable", "enable":
			return show("PATCH", "/api/v1/users/"+name, map[string]bool{"disabled": verb == "disable"})
		default:
			return show("DELETE", "/api/v1/users/"+name, nil)
		}
	case "users create":
		if fs.NArg() != 1 {
			return errors.New("users create needs a username")
		}
		in := map[string]any{"username": fs.Arg(0), "admin": *isAdmin, "displayName": *displayName, "email": *email}
		if *service {
			in["kind"] = "service"
			in["ownerGroup"] = *ownerGroup
		}
		if *pwStdin {
			pw, err := readSecret("Password: ", stderr)
			if err != nil {
				return err
			}
			in["password"] = pw
		}
		return show("POST", "/api/v1/users", in)
	case "groups list":
		return show("GET", "/api/v1/groups", nil)
	case "groups get", "groups delete":
		name, err := arg()
		if err != nil {
			return err
		}
		if verb == "get" {
			return show("GET", "/api/v1/groups/"+name, nil)
		}
		return show("DELETE", "/api/v1/groups/"+name, nil)
	case "groups put":
		name, err := arg()
		if err != nil {
			return err
		}
		in := map[string]any{"description": *description, "members": split(*members), "externalNames": split(*externalNames)}
		if *maxLifetime != "" {
			in["tokenMaxLifetime"] = *maxLifetime
		}
		if *defLifetime != "" {
			in["tokenDefaultLifetime"] = *defLifetime
		}
		err = show("PUT", "/api/v1/groups/"+name, in)
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == 404 {
			in["name"] = fs.Arg(0)
			return show("POST", "/api/v1/groups", in)
		}
		return err
	case "permissions list":
		return show("GET", "/api/v1/permissions", nil)
	case "permissions get", "permissions delete":
		name, err := arg()
		if err != nil {
			return err
		}
		if verb == "get" {
			return show("GET", "/api/v1/permissions/"+name, nil)
		}
		return show("DELETE", "/api/v1/permissions/"+name, nil)
	case "permissions put":
		if *file == "" {
			return errors.New("permissions put needs -f <file>")
		}
		data, err := os.ReadFile(*file) //nolint:gosec // G304: the user names the file.
		if err != nil {
			return err
		}
		// Reuse config as code, which accepts YAML or JSON and creates or replaces.
		doc := append([]byte("permissions:\n  - "), indentYAML(data)...)
		return show("POST", "/api/v1/system/apply", doc)
	case "scim tokens":
		return show("GET", "/api/v1/scim/tokens", nil)
	case "scim create-token":
		if *provider == "" || fs.NArg() > 0 {
			return errors.New("usage: stashyard admin scim create-token -provider <provider> [-name <name>]")
		}
		return show("POST", "/api/v1/scim/tokens", map[string]string{"provider": *provider, "name": *tokenName})
	case "scim rotate-token", "scim delete-token":
		id, err := arg()
		if err != nil {
			return err
		}
		if verb == "rotate-token" {
			return show("POST", "/api/v1/scim/tokens/"+id+"/rotate", nil)
		}
		return show("DELETE", "/api/v1/scim/tokens/"+id, nil)
	case "scim link-group":
		name, err := arg()
		if err != nil {
			return err
		}
		if *provider == "" || *displayName == "" {
			return errors.New("scim link-group needs -provider and -display-name")
		}
		return show("PUT", "/api/v1/groups/"+name+"/scim", map[string]string{"provider": *provider, "displayName": *displayName})
	case "scim unlink-group":
		name, err := arg()
		if err != nil {
			return err
		}
		return show("DELETE", "/api/v1/groups/"+name+"/scim", nil)
	case "replication status":
		return show("GET", "/api/v1/replication/status", nil)
	case "replication peers":
		return show("GET", "/api/v1/replication/peers", nil)
	case "replication get-peer", "replication delete-peer", "replication keys":
		name, err := arg()
		if err != nil {
			return err
		}
		switch verb {
		case "get-peer":
			return show("GET", "/api/v1/replication/peers/"+name, nil)
		case "delete-peer":
			return show("DELETE", "/api/v1/replication/peers/"+name, nil)
		}
		return show("GET", "/api/v1/replication/peers/"+name+"/keys", nil)
	case "replication create-peer", "replication update-peer":
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: stashyard admin replication %s <name> [-description d] [-peer-url u] [-key-file f] "+
				"[-cert-sha256 h] [-link-key-file f]", verb)
		}
		set := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
		in := map[string]any{"name": fs.Arg(0)}
		if verb == "update-peer" {
			// Keep what is not given: the API replaces the description and connection.
			var cur struct {
				Description string `json:"description"`
				URL         string `json:"url"`
				CACert      string `json:"caCert"`
				CertSHA256  string `json:"certSha256"`
			}
			if err := c.do(ctx, "GET", "/api/v1/replication/peers/"+url.PathEscape(fs.Arg(0)), nil, &cur, nil); err != nil {
				return err
			}
			in["description"], in["url"], in["caCert"], in["certSha256"] = cur.Description, cur.URL, cur.CACert, cur.CertSHA256
		}
		for _, f := range []struct{ flag, field, v string }{
			{"description", "description", *description}, {"peer-url", "url", *peerURL},
			{"cert-sha256", "certSha256", *certSHA256},
		} {
			if set[f.flag] {
				in[f.field] = f.v
			}
		}
		for name, f := range map[string]string{"key": *keyFile, "linkKey": *linkKeyFile, "caCert": *caCertFile} {
			if f == "" {
				continue
			}
			b, err := os.ReadFile(f) //nolint:gosec // G304: the user names the file.
			if err != nil {
				return err
			}
			in[name] = strings.TrimSpace(string(b))
		}
		if verb == "create-peer" {
			return show("POST", "/api/v1/replication/peers", in)
		}
		return show("PUT", "/api/v1/replication/peers/"+url.PathEscape(fs.Arg(0)), in)
	case "replication link-key", "replication finish-link-key":
		name, err := arg()
		if err != nil {
			return err
		}
		if verb == "finish-link-key" {
			return show("POST", "/api/v1/replication/peers/"+name+"/link-key/finish", nil)
		}
		in := map[string]string{}
		if *linkKeyFile != "" {
			b, err := os.ReadFile(*linkKeyFile) //nolint:gosec // G304: the user names the file.
			if err != nil {
				return err
			}
			in["linkKey"] = strings.TrimSpace(string(b))
		}
		return show("POST", "/api/v1/replication/peers/"+name+"/link-key", in)
	case "replication replicas":
		return show("GET", "/api/v1/replication/replicas", nil)
	case "replication get-replica", "replication resync", "replication retry", "replication pause", "replication resume":
		name, err := arg()
		if err != nil {
			return err
		}
		if verb == "get-replica" {
			return show("GET", "/api/v1/replication/replicas/"+name, nil)
		}
		return show("POST", "/api/v1/replication/replicas/"+name+"/"+verb, nil)
	case "replication homes":
		return show("GET", "/api/v1/replication/homes", nil)
	case "replication get-home", "replication fence", "replication unfence":
		name, err := arg()
		if err != nil {
			return err
		}
		switch verb {
		case "get-home":
			return show("GET", "/api/v1/replication/homes/"+name, nil)
		case "unfence":
			if !*force {
				return errors.New("unfencing makes the repository writable here again: only if no replica was promoted " +
					"in its place (else two sites accept writes); confirm with -force")
			}
			in := map[string]any{"force": true}
			if *cancelPending > 0 {
				in["cancelPending"] = *cancelPending
			}
			return show("POST", "/api/v1/replication/homes/"+name+"/unfence", in)
		}
		var in map[string]any
		if *peerName != "" {
			in = map[string]any{"peer": *peerName}
		}
		return show("POST", "/api/v1/replication/homes/"+name+"/fence", in)
	case "replication promote":
		name, err := arg()
		if err != nil {
			return err
		}
		in := map[string]any{"force": *force}
		if *peerList != "" {
			in["peers"] = splitList(*peerList)
		}
		if *force {
			fmt.Fprintln(os.Stderr, "warning: promoting without checking the home: if it still runs, it accepts "+
				"writes until it is fenced and demoted")
		}
		return show("POST", "/api/v1/replication/replicas/"+name+"/promote", in)
	case "replication demote":
		name, err := arg()
		if err != nil {
			return err
		}
		if *peerName == "" {
			return errors.New("usage: stashyard admin replication demote <repository> -peer <new home> [-home-repository r] " +
				"[-include p]... [-exclude p]... [-force [-home-epoch n]]")
		}
		in := map[string]any{"peer": *peerName, "repository": *homeRepo, "include": []string(include),
			"exclude": []string(exclude), "force": *force}
		if *homeEpoch > 0 {
			in["homeEpoch"] = *homeEpoch
		}
		return show("POST", "/api/v1/replication/homes/"+name+"/demote", in)
	case "replication divergence":
		q := url.Values{}
		for k, v := range map[string]string{"repository": *repository, "status": *divStatus, "reason": *reason} {
			if v != "" {
				q.Set(k, v)
			}
		}
		if *limit > 0 {
			q.Set("limit", strconv.Itoa(*limit))
		}
		p := "/api/v1/replication/divergence"
		if len(q) > 0 {
			p += "?" + q.Encode()
		}
		return show("GET", p, nil)
	case "replication get-divergence":
		id, err := arg()
		if err != nil {
			return err
		}
		return show("GET", "/api/v1/replication/divergence/"+id, nil)
	case "replication resolve":
		if fs.NArg() != 2 {
			return errors.New("usage: stashyard admin replication resolve <id> home|replica|discard")
		}
		return show("POST", "/api/v1/replication/divergence/"+url.PathEscape(fs.Arg(0))+"/resolve",
			map[string]any{"resolution": fs.Arg(1)})
	case "replication create-key":
		name, err := arg()
		if err != nil {
			return err
		}
		in := map[string]any{"name": *tokenName}
		if *expiresIn != "" {
			if _, err := iam.ParseDuration(*expiresIn); err != nil {
				return fmt.Errorf("-expires-in: %w", err)
			}
			in["expiresIn"] = *expiresIn
		}
		return show("POST", "/api/v1/replication/peers/"+name+"/keys", in)
	case "replication revoke-key":
		if fs.NArg() != 2 {
			return errors.New("usage: stashyard admin replication revoke-key <peer> <id>")
		}
		return show("DELETE", "/api/v1/replication/peers/"+url.PathEscape(fs.Arg(0))+"/keys/"+url.PathEscape(fs.Arg(1)), nil)
	case "tokens list":
		if *saName != "" {
			if *owner != "" || *expiring != "" || *query != "" {
				return errors.New("tokens list -service-account takes no other filters")
			}
			return show("GET", "/api/v1/tokens?"+url.Values{"serviceAccount": {*saName}}.Encode(), nil)
		}
		q := url.Values{}
		for k, v := range map[string]string{"owner": *owner, "expiringWithin": *expiring, "q": *query} {
			if v != "" {
				q.Set(k, v)
			}
		}
		return show("GET", "/api/v1/admin/tokens?"+q.Encode(), nil)
	case "tokens create":
		if *tokenName == "" || fs.NArg() > 0 {
			return errors.New("usage: stashyard admin tokens create -name <name> [-service-account <account>] [flags]")
		}
		in := map[string]any{"name": *tokenName, "repositories": split(*repoList), "readOnly": *readOnly}
		if *saName != "" {
			in["serviceAccount"] = *saName
		}
		if *expiresIn != "" {
			if *neverExpires {
				return errors.New("tokens create takes -expires-in or -never-expires, not both")
			}
			if _, err := iam.ParseDuration(*expiresIn); err != nil {
				return fmt.Errorf("-expires-in: %w", err)
			}
			in["expiresIn"] = *expiresIn
		}
		if *neverExpires {
			in["neverExpires"] = true
		}
		return show("POST", "/api/v1/tokens", in)
	case "tokens rotate":
		id, err := arg()
		if err != nil {
			return err
		}
		return show("POST", "/api/v1/tokens/"+id+"/rotate", nil)
	case "tokens revoke":
		id, err := arg()
		if err != nil {
			return err
		}
		return show("DELETE", "/api/v1/tokens/"+id, nil)
	case "vuln status":
		return show("GET", "/api/v1/vulnerabilities/status", nil)
	case "vuln refresh":
		return show("POST", "/api/v1/vulnerabilities/refresh", nil)
	case "vuln import":
		if *feed == "" || *file == "" {
			return errors.New("vuln import needs -feed <ecosystem> and -f <all.zip>")
		}
		f, err := os.Open(*file) //nolint:gosec // G304: the user names the file.
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		return show("POST", "/api/v1/vulnerabilities/import?"+url.Values{"feed": {*feed}}.Encode(), upload{f})
	case "vuln advisory":
		id, err := arg()
		if err != nil {
			return err
		}
		return show("GET", "/api/v1/vulnerabilities/advisories/"+id, nil)
	case "vuln package":
		if fs.NArg() != 1 {
			return errors.New("vuln package needs a package URL, e.g. pkg:npm/lodash@4.17.20")
		}
		return show("GET", "/api/v1/vulnerabilities/packages?"+url.Values{"purl": {fs.Arg(0)}}.Encode(), nil)
	case "vuln check":
		if fs.NArg() != 2 {
			return errors.New("vuln check needs a repository and a path")
		}
		return show("GET", "/api/v1/repositories/"+url.PathEscape(fs.Arg(0))+"/vulnerabilities/check?"+
			url.Values{"path": {fs.Arg(1)}}.Encode(), nil)
	case "vuln exceptions list":
		q := ""
		if *expired {
			q = "?expired=true"
		}
		return show("GET", "/api/v1/vulnerabilities/exceptions"+q, nil)
	case "vuln exceptions get", "vuln exceptions delete":
		id, err := arg()
		if err != nil {
			return err
		}
		if verb == "exceptions get" {
			return show("GET", "/api/v1/vulnerabilities/exceptions/"+id, nil)
		}
		return show("DELETE", "/api/v1/vulnerabilities/exceptions/"+id, nil)
	case "vuln exceptions create":
		life, err := iam.ParseDuration(*expires)
		if err != nil {
			return fmt.Errorf("-expires: %w", err)
		}
		in := map[string]any{"repository": *repository, "package": *pkg, "versions": *versions, "digest": *digest,
			"advisories": split(*advisories), "rules": split(*rules), "reason": *reason,
			"expiresAt": time.Now().Add(life).UTC().Format(time.RFC3339)}
		return show("POST", "/api/v1/vulnerabilities/exceptions", in)
	case "vuln report":
		if fs.NArg() != 1 {
			return errors.New("vuln report needs a repository")
		}
		q := url.Values{}
		if *failedOnly {
			q.Set("status", "failed")
		}
		if *pkg != "" {
			q.Set("package", *pkg)
		}
		path := "/api/v1/repositories/" + url.PathEscape(fs.Arg(0)) + "/vulnerabilities"
		if *format == "csv" {
			q.Set("format", "csv")
			return c.do(ctx, "GET", path+"?"+q.Encode(), nil, nil, stdout)
		}
		return show("GET", path+"?"+q.Encode(), nil)
	case "cleanup preview", "cleanup run", "cleanup runs", "cleanup trash list", "cleanup trash restore", "cleanup trash purge":
		if fs.NArg() != 1 {
			return fmt.Errorf("stashyard admin cleanup %s needs a repository", verb)
		}
		base := "/api/v1/repositories/" + url.PathEscape(fs.Arg(0))
		var idList []int64
		for _, s := range split(*ids) {
			n, err := strconv.ParseInt(s, 10, 64)
			if err != nil {
				return fmt.Errorf("-ids: %q is not a trash entry id", s)
			}
			idList = append(idList, n)
		}
		switch verb {
		case "preview":
			q := ""
			if *limit > 0 {
				q = "?limit=" + strconv.Itoa(*limit)
			}
			if *file == "" {
				return show("GET", base+"/cleanup/preview"+q, nil)
			}
			data, err := os.ReadFile(*file) //nolint:gosec // G304: the user names the file.
			if err != nil {
				return err
			}
			var draft any
			if err := json.Unmarshal(data, &draft); err != nil {
				return fmt.Errorf("%s: %w", *file, err)
			}
			return show("POST", base+"/cleanup/preview"+q, draft)
		case "run":
			return show("POST", base+"/cleanup/run", nil)
		case "runs":
			return show("GET", base+"/cleanup/runs", nil)
		case "trash list":
			return show("GET", base+"/trash?"+url.Values{"prefix": {*prefix}}.Encode(), nil)
		case "trash restore":
			return show("POST", base+"/trash/restore", map[string]any{"ids": idList, "prefix": *prefix, "all": *all})
		default: // trash purge
			if len(idList) == 0 {
				return show("DELETE", base+"/trash", nil)
			}
			for _, id := range idList {
				if err := show("DELETE", base+"/trash/"+strconv.FormatInt(id, 10), nil); err != nil {
					return err
				}
			}
			return nil
		}
	case "cleanup hold", "cleanup release":
		if fs.NArg() != 2 {
			return fmt.Errorf("stashyard admin cleanup %s needs a repository and a path", verb)
		}
		method := "PUT"
		if verb == "release" {
			method = "DELETE"
		}
		return show(method, "/api/v1/repositories/"+url.PathEscape(fs.Arg(0))+"/legal-hold?"+
			url.Values{"path": {fs.Arg(1)}}.Encode(), nil)
	case "vuln sbom":
		if fs.NArg() != 1 {
			return errors.New("vuln sbom needs a repository")
		}
		q := url.Values{}
		for k, v := range map[string]string{"format": *format, "package": *pkg, "path": *artifactPath} {
			if v != "" {
				q.Set(k, v)
			}
		}
		return c.do(ctx, "GET", "/api/v1/repositories/"+url.PathEscape(fs.Arg(0))+"/sbom?"+q.Encode(), nil, nil, stdout)
	case "audit ":
		if *format == "" {
			*format = "json"
		}
		q := url.Values{"format": {*format}}
		for k, v := range map[string]string{"actor": *actor, "action": *action, "since": *since} {
			if v != "" {
				q.Set(k, v)
			}
		}
		if *format == "json" {
			return show("GET", "/api/v1/audit?"+q.Encode(), nil)
		}
		return c.do(ctx, "GET", "/api/v1/audit?"+q.Encode(), nil, nil, stdout)
	}
	return fmt.Errorf("unknown admin command %q; see stashyard admin help", strings.TrimSpace(resource+" "+verb))
}

// indentYAML indents a YAML or JSON object so it can follow "  - " in a list. JSON is valid YAML.
func indentYAML(b []byte) []byte {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	for i := 1; i < len(lines); i++ {
		lines[i] = "    " + lines[i]
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

// resetPassword is break-glass access: it works with the database alone, without a running node or an API key.
func resetPassword(ctx context.Context, args []string, stdout, stderr io.Writer, lookup config.LookupEnv) error {
	cfg, _, rest, err := setup("admin reset-password", args, stderr, lookup)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("usage: stashyard admin reset-password <user> (password on stdin)")
	}
	pw, err := readSecret("New password: ", stderr)
	if err != nil {
		return err
	}
	pool, err := db.Open(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer db.Close(pool)
	store := iam.NewStore(pool, nil)
	u, err := store.GetUser(ctx, rest[0])
	if errors.Is(err, iam.ErrNotFound) {
		u, err = store.CreateUser(ctx, iam.NewUser{Username: rest[0], Password: pw, Admin: true})
		if err == nil {
			_, _ = fmt.Fprintf(stdout, "created admin %s\n", u.Username)
		}
		return err
	}
	if err != nil {
		return err
	}
	// A reset from the command line recovers an account: the keys made with the old password go with it.
	revoked, err := store.SetPassword(ctx, u.Username, pw, true)
	if err != nil {
		return err
	}
	if revoked > 0 {
		_, _ = fmt.Fprintf(stdout, "revoked %d API keys of %s\n", revoked, u.Username)
	}
	t, f := true, false
	if _, err := store.UpdateUser(ctx, u.Username, iam.UserPatch{Admin: &t, Disabled: &f}); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "reset the password of %s; it is an enabled admin\n", u.Username)
	return nil
}

// apply sends a configuration-as-code file to the server.
func apply(ctx context.Context, args []string, stdout, stderr io.Writer, lookup config.LookupEnv) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := addClientFlags(fs)
	file := fs.String("f", "", "YAML or JSON file with users, groups, service accounts, repositories, permissions and ciTrust")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file == "" {
		return errors.New("usage: stashyard apply -f <file>")
	}
	data, err := os.ReadFile(*file) //nolint:gosec // G304: the user names the file.
	if err != nil {
		return err
	}
	c, err := cf.client(lookup)
	if err != nil {
		return err
	}
	var out any
	if err := c.do(ctx, "POST", "/api/v1/system/apply", data, &out, nil); err != nil {
		return err
	}
	return printJSON(stdout, out)
}
