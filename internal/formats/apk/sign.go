// SPDX-License-Identifier: Apache-2.0

package apk

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- upstream indexes signed with .SIGN.RSA. use SHA-1; this server signs with SHA-256
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// keyPath holds a local or virtual repository's signing key, sealed with the secrets key.
const keyPath = dirMeta + "/key"

// errNoKey means indexes cannot be signed: signing keys are stored sealed with the secrets key.
var errNoKey = errors.New("signing apk repositories needs a secrets key (secrets.key / STASHYARD_SECRETS_KEY)")

// keyName is the file name clients install the repository's public key as, in /etc/apk/keys: apk finds the key
// for an index by the name its signature carries.
func keyName(rp *repo.Repository) string { return "stashyard-" + signedName(rp) + ".rsa.pub" }

// signedName is the name a repository signs its indexes as: a replica signs with its home's key (replicated to it),
// under its home's name.
func signedName(rp *repo.Repository) string {
	if rp.IsReplica() {
		return rp.Local.Replica.HomeRepository(rp.Name)
	}
	return rp.Name
}

// signingKey returns the repository's RSA key: generated once (one node at a time across the cluster), stored
// sealed with the secrets key, and the same on every node.
func (h *handler) signingKey(ctx context.Context, rp *repo.Repository) (*rsa.PrivateKey, error) {
	if k, ok := h.keys.Load(rp.ID); ok {
		return k.(*rsa.PrivateKey), nil
	}
	box := h.svc.Repos.Box()
	if !box.Enabled() {
		return nil, errNoKey
	}
	load := func() (*rsa.PrivateKey, error) {
		a, err := h.svc.Artifacts.Get(ctx, rp.ID, keyPath)
		if err != nil {
			return nil, err
		}
		sealed, err := h.readArtifact(ctx, a, 1<<16)
		if err != nil {
			return nil, err
		}
		der, err := box.Open(string(sealed))
		if err != nil {
			return nil, fmt.Errorf("open the signing key of %s: %w", rp.Name, err)
		}
		return x509.ParsePKCS1PrivateKey([]byte(der))
	}
	k, err := load()
	if errors.Is(err, artifact.ErrNotFound) && rp.IsReplica() {
		// A replica never makes a key of its own: its home's reaches it with replication.
		return nil, format.ErrNotReplicated
	}
	if errors.Is(err, artifact.ErrNotFound) {
		err = h.svc.Lock(ctx, func(ctx context.Context) error {
			if k, err = load(); !errors.Is(err, artifact.ErrNotFound) {
				return err
			}
			if k, err = rsa.GenerateKey(rand.Reader, 4096); err != nil {
				return err
			}
			sealed, err := box.Seal(string(x509.MarshalPKCS1PrivateKey(k)))
			if err != nil {
				return err
			}
			upl, err := h.svc.Blobs.Ingest(ctx, strings.NewReader(sealed), blob.Expect{Size: int64(len(sealed))})
			if err != nil {
				return err
			}
			defer upl.Discard(ctx)
			_, err = h.svc.Artifacts.Put(ctx, rp.ID, keyPath, upl, artifact.PutOptions{ContentType: "application/octet-stream"})
			return err
		}, keyLock(rp.Name)...)
	}
	if err != nil {
		return nil, err
	}
	h.keys.Store(rp.ID, k)
	return k, nil
}

func publicPEM(k *rsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// signIndex builds a signed APKINDEX.tar.gz: a gzip member with the signature (.SIGN.RSA256.<key name>, over the
// SHA-256 of the next member) and then the gzip member holding DESCRIPTION and APKINDEX.
func signIndex(k *rsa.PrivateKey, name, description string, index []byte) ([]byte, error) {
	var body bytes.Buffer
	if err := tarGz(&body, true, map[string][]byte{"DESCRIPTION": []byte(description), "APKINDEX": index}, "DESCRIPTION", "APKINDEX"); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body.Bytes())
	sig, err := rsa.SignPKCS1v15(nil, k, crypto.SHA256, sum[:])
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	sigName := ".SIGN.RSA256." + name
	if err := tarGz(&out, false, map[string][]byte{sigName: sig}, sigName); err != nil {
		return nil, err
	}
	out.Write(body.Bytes())
	return out.Bytes(), nil
}

// tarGz writes a gzip member holding a tar of the files, in order. Only the last section of an apk file ends the
// tar archive; earlier ones stop after their last file, as abuild writes them.
func tarGz(w io.Writer, end bool, files map[string][]byte, order ...string) error {
	zw, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(zw)
	for _, n := range order {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Format: tar.FormatUSTAR,
			Uname: "root", Gname: "root"}); err != nil {
			return err
		}
		if _, err := tw.Write(files[n]); err != nil {
			return err
		}
	}
	if end {
		err = tw.Close()
	} else {
		err = tw.Flush()
	}
	if err != nil {
		return err
	}
	return zw.Close()
}

// maxIndexMembers is how many gzip members an APKINDEX.tar.gz may have: a signature section and the index (which
// apk-tools also accepts split in two).
const maxIndexMembers = 3

// indexSig is one of an index's signatures: .SIGN.RSA.<key> (SHA-1) or .SIGN.RSA256.<key>, and its bytes.
type indexSig struct {
	name string
	sig  []byte
}

// indexContent is a signed APKINDEX.tar.gz taken apart: its signatures (if any) and its APKINDEX.
type indexContent struct {
	sigs   []indexSig
	signed []byte // the gzip members the signatures cover, as stored
	index  []byte
}

// readSignedIndex takes an APKINDEX.tar.gz apart. A signed index's first gzip member holds only signatures, and its
// APKINDEX is taken only from the members after it, which the signatures cover; an unsigned index has no
// signatures anywhere. All members together unpack to at most maxIndex.
func readSignedIndex(b []byte, maxIndex int64) (*indexContent, error) {
	out := &indexContent{}
	cr := &countingReader{r: bufio.NewReader(bytes.NewReader(b))}
	var hashed bytes.Buffer
	left := maxIndex // shared by every member
	unsigned := false
	for member := 0; ; member++ {
		if member == 1 && len(out.sigs) > 0 {
			cr.h = writerHash{&hashed}
		}
		zr, err := gzip.NewReader(cr)
		if errors.Is(err, io.EOF) && member > 0 {
			break
		}
		if err != nil {
			return nil, errors.New("not a gzipped APKINDEX")
		}
		if member >= maxIndexMembers {
			return nil, errors.New("the APKINDEX.tar.gz has too many sections")
		}
		zr.Multistream(false)
		c := &capped{r: zr, n: left}
		tr := tar.NewReader(c)
		for first := true; ; first = false {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("invalid APKINDEX.tar.gz: %w", err)
			}
			isSig := strings.HasPrefix(hdr.Name, ".SIGN.")
			if member == 0 && first {
				unsigned = !isSig
			}
			switch {
			case isSig && (member > 0 || unsigned):
				return nil, errors.New("the APKINDEX.tar.gz has a signature outside its signature section")
			case isSig:
				sig, err := io.ReadAll(io.LimitReader(tr, 1<<16))
				if err != nil {
					return nil, err
				}
				out.sigs = append(out.sigs, indexSig{name: hdr.Name, sig: sig})
			case member == 0 && !unsigned:
				return nil, errors.New("the APKINDEX.tar.gz's signature section holds more than signatures")
			case hdr.Name == "APKINDEX":
				if out.index != nil {
					return nil, errors.New("the APKINDEX.tar.gz has more than one APKINDEX")
				}
				if out.index, err = io.ReadAll(tr); err != nil {
					return nil, err
				}
			}
		}
		// Drain the member to its end (the signed bytes include its trailer), within the shared budget.
		if _, err := io.Copy(io.Discard, c); err != nil {
			return nil, fmt.Errorf("invalid APKINDEX.tar.gz: %w", err)
		}
		left = c.n
	}
	if out.index == nil {
		return nil, errors.New("the APKINDEX.tar.gz has no APKINDEX")
	}
	out.signed = hashed.Bytes()
	return out, nil
}

// writerHash adapts a buffer to hash.Hash's Write, to collect the signed bytes.
type writerHash struct{ b *bytes.Buffer }

func (w writerHash) Write(p []byte) (int, error) { return w.b.Write(p) }
func (w writerHash) Sum(b []byte) []byte         { return b }
func (w writerHash) Reset()                      { w.b.Reset() }
func (w writerHash) Size() int                   { return 0 }
func (w writerHash) BlockSize() int              { return 1 }

var _ hash.Hash = writerHash{}

// verify checks an index's signatures against trusted keys, by the key name each carries: one must verify.
func (c *indexContent) verify(keys map[string]*rsa.PublicKey) error {
	if len(c.sigs) == 0 {
		return errors.New("the index is not signed")
	}
	var last error
	for _, s := range c.sigs {
		var name string
		var h crypto.Hash
		switch {
		case strings.HasPrefix(s.name, ".SIGN.RSA256."):
			name, h = strings.TrimPrefix(s.name, ".SIGN.RSA256."), crypto.SHA256
		case strings.HasPrefix(s.name, ".SIGN.RSA."):
			name, h = strings.TrimPrefix(s.name, ".SIGN.RSA."), crypto.SHA1
		default:
			last = fmt.Errorf("unknown signature %s", s.name)
			continue
		}
		k := keys[name]
		if k == nil {
			last = fmt.Errorf("the index is signed with %s, which is not a trusted key", name)
			continue
		}
		var sum []byte
		if h == crypto.SHA256 {
			d := sha256.Sum256(c.signed)
			sum = d[:]
		} else {
			d := sha1.Sum(c.signed) // #nosec G401 -- see the import
			sum = d[:]
		}
		if err := rsa.VerifyPKCS1v15(k, h, sum, s.sig); err != nil {
			last = fmt.Errorf("the index signature does not verify with %s", name)
			continue
		}
		return nil
	}
	return last
}

func parsePublicKey(b []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("not a PEM public key")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		if k, err2 := x509.ParsePKCS1PublicKey(block.Bytes); err2 == nil {
			return k, nil
		}
		return nil, err
	}
	k, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA public key")
	}
	return k, nil
}

// key serves the repository's public key, as /etc/apk/keys/<key name> wants it.
func (h *handler) key(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	if rp.Kind == repo.Remote {
		h.fail(w, fmt.Errorf("%w: a remote repository passes the upstream's signatures through; use the upstream's keys", httpx.ErrNotFound))
		return
	}
	if name != keyName(rp) {
		h.fail(w, fmt.Errorf("%w: the repository's key is keys/%s", httpx.ErrNotFound, keyName(rp)))
		return
	}
	k, err := h.signingKey(r.Context(), rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	b, err := publicPEM(&k.PublicKey)
	if err != nil {
		h.fail(w, err)
		return
	}
	serveDoc(w, r, b, "application/x-pem-file")
}
