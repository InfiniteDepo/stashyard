// SPDX-License-Identifier: Apache-2.0

package repo_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/secret"
)

func TestExportTargetValidation(t *testing.T) {
	s := repo.NewStore(dbtest.New(t), box(t), nil, known)
	ctx := context.Background()
	s3 := func(mod func(*repo.ExportTarget)) repo.ExportTarget {
		tg := repo.ExportTarget{Name: "mirror", Type: repo.ExportS3, Bucket: "example-bucket", Region: "eu-west-1"}
		if mod != nil {
			mod(&tg)
		}
		return tg
	}
	az := func(mod func(*repo.ExportTarget)) repo.ExportTarget {
		tg := repo.ExportTarget{Name: "archive", Type: repo.ExportAzure, Account: "exampleacct", Container: "files"}
		if mod != nil {
			mod(&tg)
		}
		return tg
	}
	creds := func(c repo.ExportCredentials) func(*repo.ExportTarget) {
		return func(tg *repo.ExportTarget) { tg.Credentials = &c }
	}
	for name, tc := range map[string]struct {
		format  string
		targets []repo.ExportTarget
		want    string // "" for valid
	}{
		"s3":        {targets: []repo.ExportTarget{s3(nil)}},
		"azure":     {targets: []repo.ExportTarget{az(nil)}},
		"both":      {targets: []repo.ExportTarget{s3(nil), az(nil)}},
		"s3 keys":   {targets: []repo.ExportTarget{s3(creds(repo.ExportCredentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: ptr("secret")}))}},
		"s3 role":   {targets: []repo.ExportTarget{s3(creds(repo.ExportCredentials{RoleARN: "arn:aws:iam::123456789012:role/export", ExternalID: "x"}))}},
		"azure key": {targets: []repo.ExportTarget{az(creds(repo.ExportCredentials{AccountKey: ptr("a2V5")}))}},
		"azure sas": {targets: []repo.ExportTarget{az(creds(repo.ExportCredentials{SASToken: ptr("sv=2024&sig=x")}))}},
		"azurite http key": {targets: []repo.ExportTarget{az(func(tg *repo.ExportTarget) {
			tg.Endpoint = "http://azurite.example.org:10000/exampleacct"
			tg.Credentials = &repo.ExportCredentials{AccountKey: ptr("a2V5")}
		})}},
		"loopback http sas": {targets: []repo.ExportTarget{az(func(tg *repo.ExportTarget) {
			tg.Endpoint = "http://127.0.0.1:10000/exampleacct"
			tg.Credentials = &repo.ExportCredentials{SASToken: ptr("sv=x")}
		})}},
		"s3 prefix": {targets: []repo.ExportTarget{s3(func(tg *repo.ExportTarget) { tg.Prefix = "team/releases" })}},

		"not generic":      {format: "other", targets: []repo.ExportTarget{s3(nil)}, want: "generic repositories only"},
		"bad name":         {targets: []repo.ExportTarget{s3(func(tg *repo.ExportTarget) { tg.Name = "Bad Name" })}, want: "name"},
		"duplicate name":   {targets: []repo.ExportTarget{s3(nil), s3(nil)}, want: "used twice"},
		"bad type":         {targets: []repo.ExportTarget{s3(func(tg *repo.ExportTarget) { tg.Type = "gcs" })}, want: "type must be"},
		"no bucket":        {targets: []repo.ExportTarget{s3(func(tg *repo.ExportTarget) { tg.Bucket = "" })}, want: "bucket"},
		"no account":       {targets: []repo.ExportTarget{az(func(tg *repo.ExportTarget) { tg.Account = "" })}, want: "account"},
		"bad container":    {targets: []repo.ExportTarget{az(func(tg *repo.ExportTarget) { tg.Container = "Files" })}, want: "container"},
		"azure bucket":     {targets: []repo.ExportTarget{az(func(tg *repo.ExportTarget) { tg.Bucket = "b" })}, want: "s3 targets only"},
		"s3 account":       {targets: []repo.ExportTarget{s3(func(tg *repo.ExportTarget) { tg.Container = "files" })}, want: "azure targets only"},
		"s3 account key":   {targets: []repo.ExportTarget{s3(creds(repo.ExportCredentials{AccountKey: ptr("k")}))}, want: "azure targets only"},
		"azure s3 keys":    {targets: []repo.ExportTarget{az(creds(repo.ExportCredentials{AccessKeyID: "AKIDEXAMPLE"}))}, want: "s3 targets only"},
		"key and sas":      {targets: []repo.ExportTarget{az(creds(repo.ExportCredentials{AccountKey: ptr("k"), SASToken: ptr("s")}))}, want: "not both"},
		"key id alone":     {targets: []repo.ExportTarget{s3(creds(repo.ExportCredentials{AccessKeyID: "AKIDEXAMPLE"}))}, want: "together"},
		"secret alone":     {targets: []repo.ExportTarget{s3(creds(repo.ExportCredentials{SecretAccessKey: ptr("s")}))}, want: "together"},
		"bad role":         {targets: []repo.ExportTarget{s3(creds(repo.ExportCredentials{RoleARN: "export"}))}, want: "ARN"},
		"external id only": {targets: []repo.ExportTarget{s3(creds(repo.ExportCredentials{ExternalID: "x"}))}, want: "needs a roleARN"},
		"http sas": {targets: []repo.ExportTarget{az(func(tg *repo.ExportTarget) {
			tg.Endpoint = "http://blob.example.org/exampleacct"
			tg.Credentials = &repo.ExportCredentials{SASToken: ptr("sv=x")}
		})}, want: "clear text"},
		"http entra":      {targets: []repo.ExportTarget{az(func(tg *repo.ExportTarget) { tg.Endpoint = "http://blob.example.org/exampleacct" })}, want: "clear text"},
		"bad endpoint":    {targets: []repo.ExportTarget{s3(func(tg *repo.ExportTarget) { tg.Endpoint = "ftp://s3.example.org" })}, want: "endpoint"},
		"endpoint query":  {targets: []repo.ExportTarget{s3(func(tg *repo.ExportTarget) { tg.Endpoint = "https://s3.example.org/?x=1" })}, want: "endpoint"},
		"absolute prefix": {targets: []repo.ExportTarget{s3(func(tg *repo.ExportTarget) { tg.Prefix = "/abs" })}, want: "prefix"},
		"dotdot prefix":   {targets: []repo.ExportTarget{s3(func(tg *repo.ExportTarget) { tg.Prefix = "a/../b" })}, want: "prefix"},
		"bad region":      {targets: []repo.ExportTarget{s3(func(tg *repo.ExportTarget) { tg.Region = "EU West" })}, want: "region"},
		"too many": {targets: func() []repo.ExportTarget {
			var ts []repo.ExportTarget
			for i := range repo.MaxExportTargets + 1 {
				ts = append(ts, s3(func(tg *repo.ExportTarget) { tg.Name = "t" + string(rune('a'+i)) }))
			}
			return ts
		}(), want: "at most"},
	} {
		t.Run(name, func(t *testing.T) {
			format := tc.format
			if format == "" {
				format = "generic"
			}
			_, err := s.Create(ctx, &repo.Repository{Name: "r" + strings.ReplaceAll(strings.ToLower(name), " ", "-"),
				Format: format, Kind: repo.Local, Local: &repo.LocalConfig{ExportTargets: tc.targets}})
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.want != "" && (!errors.Is(err, repo.ErrInvalid) || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("got %v, want an invalid-repository error naming %q", err, tc.want)
			}
		})
	}
}

func TestExportTargetSecrets(t *testing.T) {
	s := repo.NewStore(dbtest.New(t), box(t), nil, known)
	ctx := context.Background()
	r, err := s.Create(ctx, &repo.Repository{Name: "files", Format: "generic", Kind: repo.Local, Local: &repo.LocalConfig{
		ExportTargets: []repo.ExportTarget{
			{Name: "s3", Type: repo.ExportS3, Bucket: "example-bucket", Credentials: &repo.ExportCredentials{
				AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: ptr("s3-secret-value")}},
			{Name: "az", Type: repo.ExportAzure, Account: "exampleacct", Container: "files", Credentials: &repo.ExportCredentials{
				SASToken: ptr("sas-secret-value")}},
		}}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "secret-value") || !strings.Contains(string(b), `"secretAccessKeySet":true`) ||
		!strings.Contains(string(b), `"sasTokenSet":true`) || !strings.Contains(string(b), `"accountKeySet":false`) {
		t.Fatalf("API form: %s", b)
	}
	open := s.Box().Open
	sec, err := r.OpenExportSecrets("s3", open)
	if err != nil || sec.SecretAccessKey != "s3-secret-value" {
		t.Fatalf("s3 secrets: %+v %v", sec, err)
	}
	fp := r.ExportFingerprint("s3")

	// An update without secrets keeps them; the settings may change.
	up := r.Clone()
	up.Local.ExportTargets[0].Prefix = "releases/"
	if r, err = s.Update(ctx, "files", up); err != nil {
		t.Fatal(err)
	}
	if sec, _ := r.OpenExportSecrets("s3", open); sec.SecretAccessKey != "s3-secret-value" {
		t.Fatal("an update without the secret lost it")
	}
	if r.ExportFingerprint("s3") != fp {
		t.Error("a prefix change changed the client fingerprint")
	}
	// A new secret replaces it and changes the fingerprint.
	up = r.Clone()
	up.Local.ExportTargets[0].Credentials.SecretAccessKey = ptr("rotated")
	if r, err = s.Update(ctx, "files", up); err != nil {
		t.Fatal(err)
	}
	if sec, _ := r.OpenExportSecrets("s3", open); sec.SecretAccessKey != "rotated" || r.ExportFingerprint("s3") == fp {
		t.Fatal("rotated secret not stored")
	}
	// "" clears a secret.
	up = r.Clone()
	up.Local.ExportTargets[1].Credentials.SASToken = ptr("")
	if r, err = s.Update(ctx, "files", up); err != nil {
		t.Fatal(err)
	}
	if tg, _ := r.ExportTarget("az"); tg.Credentials.SASTokenSet {
		t.Fatal("SAS token not cleared")
	}
	// A target that changes type does not inherit the old type's secrets.
	up = r.Clone()
	up.Local.ExportTargets[0] = repo.ExportTarget{Name: "s3", Type: repo.ExportAzure, Account: "exampleacct", Container: "c2c"}
	if r, err = s.Update(ctx, "files", up); err != nil {
		t.Fatal(err)
	}
	if sec, _ := r.OpenExportSecrets("s3", open); sec != (repo.ExportSecrets{}) {
		t.Fatalf("secrets carried over to another type: %+v", sec)
	}
	if got := r.ExportTargets()[0].Key("a/b.txt"); got != "a/b.txt" {
		t.Errorf("key without prefix: %q", got)
	}
	if got := (repo.ExportTarget{Prefix: "releases"}).Key("a/b.txt"); got != "releases/a/b.txt" {
		t.Errorf("key with prefix: %q", got)
	}

	// Without a master key, secrets cannot be stored.
	noKey, err := secret.NewBox("")
	if err != nil {
		t.Fatal(err)
	}
	_, err = repo.NewStore(dbtest.New(t), noKey, nil, known).Create(ctx, &repo.Repository{Name: "files", Format: "generic",
		Kind: repo.Local, Local: &repo.LocalConfig{ExportTargets: []repo.ExportTarget{{Name: "s3", Type: repo.ExportS3,
			Bucket: "example-bucket", Credentials: &repo.ExportCredentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: ptr("x")}}}}})
	if !errors.Is(err, repo.ErrInvalid) || !errors.Is(err, secret.ErrNoKey) {
		t.Fatalf("a secret without a master key: %v", err)
	}
}
