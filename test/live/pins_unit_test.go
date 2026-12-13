// SPDX-License-Identifier: Apache-2.0

package live

import (
	"strings"
	"testing"
)

const (
	pinA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	pinB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// upstreamSays returns an upstream lookup answering sum, and how many times it was asked.
func upstreamSays(sum string) (func() string, *int) {
	n := 0
	return func() string { n++; return sum }, &n
}

func TestExpectedSumPinnedNotFull(t *testing.T) {
	up, asked := upstreamSays(pinB)
	sum, source, err := expectedSum(false, pinA, up)
	if err != nil || sum != pinA || source != "pinned" {
		t.Errorf("got %q %q %v, want the pin", sum, source, err)
	}
	if *asked != 0 {
		t.Errorf("the upstream was asked %d times for a pinned package outside the full set", *asked)
	}
}

// A pinned package's file passes when it matches the pin, and fails with both checksums named when it does not.
func TestCheckSumPinned(t *testing.T) {
	up, asked := upstreamSays(pinB)
	if err := checkSum(false, "sha1", pinA, up, "a.jar", pinA); err != nil {
		t.Errorf("a file matching the pin: %v", err)
	}
	err := checkSum(false, "sha1", pinA, up, "a.jar", pinB)
	if err == nil {
		t.Fatal("a file that differs from the pin passes")
	}
	if want := "a.jar: sha1 " + pinB + ", pinned " + pinA; err.Error() != want {
		t.Errorf("error %q, want %q", err, want)
	}
	if *asked != 0 {
		t.Errorf("the upstream was asked %d times", *asked)
	}
}

// In the full set, an upstream that differs from the pin fails, even for a file that matches the pin.
func TestCheckSumFullRepublished(t *testing.T) {
	up, asked := upstreamSays(pinB)
	err := checkSum(true, "sha1", pinA, up, "a.jar", pinA)
	if err == nil || !strings.Contains(err.Error(), "re-published") || *asked != 1 {
		t.Errorf("got %v after %d upstream requests, want the re-published error", err, *asked)
	}
	up, _ = upstreamSays(pinA)
	if err := checkSum(true, "sha1", pinA, up, "a.jar", pinA); err != nil {
		t.Errorf("full set, the upstream matching the pin: %v", err)
	}
}

func TestCheckSumUnpinned(t *testing.T) {
	up, _ := upstreamSays(pinB)
	if err := checkSum(false, "sha1", "", up, "a.jar", pinB); err != nil {
		t.Errorf("a file matching the upstream: %v", err)
	}
	if err := checkSum(false, "sha1", "", up, "a.jar", pinA); err == nil || err.Error() != "a.jar: sha1 "+pinA+", upstream "+pinB {
		t.Errorf("a file that differs from the upstream: %v", err)
	}
}

func TestExpectedSumUnpinnedAsksUpstream(t *testing.T) {
	for _, full := range []bool{false, true} {
		up, asked := upstreamSays(pinB)
		sum, source, err := expectedSum(full, "", up)
		if err != nil || sum != pinB || source != "upstream" || *asked != 1 {
			t.Errorf("full=%v: got %q %q %v after %d upstream requests, want the upstream's", full, sum, source, err, *asked)
		}
	}
}

func TestExpectedSumFullMatchingPin(t *testing.T) {
	up, asked := upstreamSays(pinA)
	sum, _, err := expectedSum(true, pinA, up)
	if err != nil || sum != pinA || *asked != 1 {
		t.Errorf("got %q %v after %d upstream requests, want the pin, checked upstream once", sum, err, *asked)
	}
}

func TestExpectedSumFullRepublished(t *testing.T) {
	up, asked := upstreamSays(pinB)
	sum, _, err := expectedSum(true, pinA, up)
	if err == nil || *asked != 1 {
		t.Fatalf("an upstream that differs from the pin passes in the full set (%d upstream requests)", *asked)
	}
	for _, s := range []string{pinA, pinB, "re-published", refreshPins} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("the error %q does not mention %q", err, s)
		}
	}
	if sum != pinA {
		t.Errorf("got %q, want the pin still", sum)
	}
}

const pinsDoc = `{
  "_comment": "x",
  "maven": [
    { "name": "g:a", "version": "1.0", "pr": true, "why": "first" },
    { "name": "g:a", "version": "1.0", "classifier": "natives", "sha1": "old", "pr": true, "why": "classifier" },
    { "name": "g:b", "version": "2.0", "why": "nightly" }
  ],
  "npm": [
    { "name": "g:a", "version": "1.0", "pr": true, "why": "same name, another list" }
  ],
  "vulnerable": {
    "maven": { "name": "g:a", "blocked": "1.0", "cve": "CVE-0000-0000", "fixed": "1.1" }
  }
}
`

func TestRewritePins(t *testing.T) {
	updates := []pinUpdate{
		{Format: "maven", Name: "g:a", Version: "1.0", Field: "sha1", Sum: pinA},
		{Format: "maven", Name: "g:a", Version: "1.0", Classifier: "natives", Field: "sha1", Sum: pinB},
		{Format: "maven", Name: "g:b", Version: "2.0", Field: "sha256", Sum: "cc"},
		{Format: "npm", Name: "g:a", Version: "1.0", Field: "sha512", Sum: "dd"},
	}
	got, err := rewritePins([]byte(pinsDoc), updates)
	if err != nil {
		t.Fatal(err)
	}
	want := `{
  "_comment": "x",
  "maven": [
    { "name": "g:a", "version": "1.0", "sha1": "` + pinA + `", "pr": true, "why": "first" },
    { "name": "g:a", "version": "1.0", "classifier": "natives", "sha1": "` + pinB + `", "pr": true, "why": "classifier" },
    { "name": "g:b", "version": "2.0", "sha256": "cc", "why": "nightly" }
  ],
  "npm": [
    { "name": "g:a", "version": "1.0", "sha512": "dd", "pr": true, "why": "same name, another list" }
  ],
  "vulnerable": {
    "maven": { "name": "g:a", "blocked": "1.0", "cve": "CVE-0000-0000", "fixed": "1.1" }
  }
}
`
	if string(got) != want {
		t.Errorf("rewritten:\n%s\nwant:\n%s", got, want)
	}
	// Re-running is a no-op.
	again, err := rewritePins(got, updates)
	if err != nil || string(again) != want {
		t.Errorf("a second run changed the file (%v):\n%s", err, again)
	}
}

func TestRewritePinsUnmatched(t *testing.T) {
	for _, u := range []pinUpdate{
		{Format: "maven", Name: "g:c", Version: "1.0", Field: "sha1", Sum: pinA},
		{Format: "pypi", Name: "g:a", Version: "1.0", Field: "sha1", Sum: pinA},
		{Format: "maven", Name: "g:a", Version: "1.0", Field: "crc32", Sum: pinA},
	} {
		if _, err := rewritePins([]byte(pinsDoc), []pinUpdate{u}); err == nil {
			t.Errorf("%+v: no error", u)
		}
	}
}
