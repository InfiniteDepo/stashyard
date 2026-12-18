// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/infinitedepo/stashyard/internal/app"
	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/formats/all"
	"github.com/infinitedepo/stashyard/internal/rewrap"
	"github.com/infinitedepo/stashyard/internal/secret"
)

// adminRewrap moves every stored secret to the current master key, directly against the database and storage
// with the node configuration (docs/how-to/rotate-master-key.md). It is safe while nodes serve traffic, and on
// several machines at once: runs take turns under a cluster-wide lock.
func adminRewrap(ctx context.Context, args []string, stdout, stderr io.Writer, lookup config.LookupEnv) error {
	var (
		dryRun bool
		batch  int
	)
	cfg, log, rest, err := setupWith("admin rewrap", args, stderr, lookup, func(fs *flag.FlagSet) {
		fs.BoolVar(&dryRun, "dry-run", false, "report what is sealed with which key; change nothing")
		fs.IntVar(&batch, "batch-size", rewrap.DefaultBatchSize, "rows read and re-wrapped per transaction")
	})
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return errors.New("usage: stashyard admin rewrap [-dry-run] [-batch-size N]")
	}
	box, err := secret.New(cfg.Secrets.Keys())
	if err != nil {
		return err
	}
	if !box.Enabled() {
		return errors.New("secrets.key (STASHYARD_SECRETS_KEY) is not set: there is no current key to re-wrap with")
	}
	pool, err := db.Open(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer db.Close(pool)
	driver, err := app.OpenStorage(ctx, cfg.Storage)
	if err != nil {
		return err
	}
	all.Register()
	blobs := blob.NewStore(pool, driver)
	store := rewrap.New(pool, box, blobs, artifact.NewStore(pool, blobs, log), log)

	prev := strings.Join(box.PreviousKeyIDs(), ", ")
	if prev == "" {
		prev = "none"
	}
	_, _ = fmt.Fprintf(stdout, "current key: %s\nprevious keys: %s\n\n", box.CurrentKeyID(), prev)
	rep, rerr := store.Rewrap(ctx, rewrap.Options{DryRun: dryRun, BatchSize: batch})
	printRewrapReport(stdout, rep)
	if rerr != nil && !errors.Is(rerr, rewrap.ErrFailed) {
		return fmt.Errorf("rewrap stopped (run it again to resume): %w", rerr)
	}
	st, err := store.Status(ctx)
	if err != nil {
		return err
	}
	old := st.OnOldKeys()
	if st.Unreadable > 0 {
		_, _ = fmt.Fprintf(stdout, "\n%d stored secrets could not be read, so the keys they need are unknown: keep every "+
			"previous key until they can be read (see the failures above).\n", st.Unreadable)
	}
	switch {
	case st.Removable():
		_, _ = fmt.Fprintln(stdout, "\nNo stored secret needs a previous key: they can be removed from secrets.previousKeys.")
	case len(old) == 0: // only unreadable values, reported above
	case dryRun:
		_, _ = fmt.Fprintf(stdout, "\nStill on other keys: %s. Run without -dry-run to re-wrap them.\n", formatCounts(old))
	default:
		_, _ = fmt.Fprintf(stdout, "\nStill on other keys: %s. Keep those keys until they are 0.\n", formatCounts(old))
	}
	return rerr
}

func printRewrapReport(w io.Writer, rep rewrap.Report) {
	verb := "rewrapped"
	if rep.DryRun {
		verb = "to rewrap"
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', tabwriter.AlignRight)
	_, _ = fmt.Fprintf(tw, "location\tvalues\ton current key\t%s\tchanged meanwhile\tfailed\t\n", verb)
	for _, l := range rep.Locations {
		_, _ = fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t\n", l.Name, l.Values, l.Current, l.Rewrapped, l.Changed, l.Failed)
	}
	_ = tw.Flush()
	for _, f := range rep.Failures {
		_, _ = fmt.Fprintf(w, "failed: %s: %s\n", f.Ref, f.Err)
	}
}

func formatCounts(m map[string]int) string {
	var parts []string
	for _, id := range slices.Sorted(maps.Keys(m)) {
		parts = append(parts, fmt.Sprintf("%d on key %s", m[id], id))
	}
	return strings.Join(parts, ", ")
}

// adminKeyID prints the ID of a master key read from stdin, as sealed values and error messages name it.
func adminKeyID(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		return errors.New("usage: stashyard admin key-id (the base64 key on stdin)")
	}
	k, err := readSecret("Master key (base64): ", stderr)
	if err != nil {
		return err
	}
	id, err := secret.KeyID(k)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout, id)
	return nil
}

// adminDerivationKey prints the derivation root of a master key read from stdin, for secrets.derivationKey: it keeps
// the keys derived from that master key (apt and rpm signing keys, ...) without keeping the master key.
func adminDerivationKey(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		return errors.New("usage: stashyard admin derivation-key (the base64 master key on stdin)")
	}
	k, err := readSecret("Master key (base64): ", stderr)
	if err != nil {
		return err
	}
	root, err := secret.DerivationRoot(k)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdout, root)
	return nil
}
