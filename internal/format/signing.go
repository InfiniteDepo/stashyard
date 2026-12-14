// SPDX-License-Identifier: Apache-2.0

package format

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/infinitedepo/stashyard/internal/httpx"
)

// Seeder is implemented by formats that derive a repository's signing key from the secrets key (secret.Box
// DeriveKey with SigningSeedPurpose) instead of storing it. A replica (ADR 0018) cannot derive its home's key, so it
// keeps the home's seed, sealed with its own secrets key, in SeedFile, and signs with it: both sites serve the same
// key and byte-identical signed indexes.
type Seeder interface {
	SeedFile() SealedFile
}

// SigningSeedPurpose is the DeriveKey purpose of a repository's signing seed in a Seeder format.
func SigningSeedPurpose(format string, id int64, created time.Time) string {
	return format + "-signing:" + strconv.FormatInt(id, 10) + ":" + created.UTC().Format(time.RFC3339)
}

// SigningSeed is a home's signing seed as a replica keeps it, with the identity of the repository at the home that
// what a format signs depends on.
type SigningSeed struct {
	Seed []byte `json:"seed"`
	// HomeID, Name and CreatedAt are the repository's at its home.
	HomeID    int64     `json:"homeId"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"createdAt"`
}

// ErrNotReplicated means a replica cannot sign yet: the home's signing material has not reached it.
var ErrNotReplicated = fmt.Errorf("%w: this replica has not received its home's signing key yet; "+
	"it signs once replication has copied it (stashyard admin replication replicas)", httpx.ErrConflict)

// Opener opens a value sealed with the secrets key.
type Opener interface {
	Open(sealed string) (string, error)
}

// ParseSigningSeed opens a replica's seed file (its sealed content).
func ParseSigningSeed(box Opener, sealed []byte) (*SigningSeed, error) {
	plain, err := box.Open(string(sealed))
	if err != nil {
		return nil, fmt.Errorf("open the replicated signing seed: %w", err)
	}
	var s SigningSeed
	if err := json.Unmarshal([]byte(plain), &s); err != nil || len(s.Seed) < 32 || s.CreatedAt.IsZero() {
		return nil, errors.New("the replicated signing seed is malformed")
	}
	return &s, nil
}

// MarshalSigningSeed is the plaintext of a seed file; seal it with the secrets key.
func MarshalSigningSeed(s *SigningSeed) string {
	b, _ := json.Marshal(s)
	return string(b)
}
