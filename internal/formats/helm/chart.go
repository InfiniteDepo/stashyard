// SPDX-License-Identifier: Apache-2.0

package helm

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"
)

// maxChartYAML caps a chart's Chart.yaml.
const maxChartYAML = 1 << 20

// maxDecompressed caps a chart's unpacked size, as Helm's MaxDecompressedChartSize does: a small archive must not
// cost unbounded work to read.
const maxDecompressed = 100 << 20

// capReader fails once more than n bytes are read through it.
type capReader struct {
	r io.Reader
	n int64
}

func (c *capReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.n -= int64(n); c.n < 0 {
		return n, errors.New("the chart is larger than 100 MiB unpacked")
	}
	return n, err
}

// readChart reads a chart archive's Chart.yaml: a gzipped tarball whose entries are all under <name>/. The fields
// come back as the index entry's (the index repeats Chart.yaml).
func readChart(r io.Reader) (map[string]any, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, errors.New("the chart is not gzipped")
	}
	tr := tar.NewReader(&capReader{r: zr, n: maxDecompressed})
	top := ""
	var chart map[string]any
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the chart is not a valid tarball: %w", err)
		}
		dir, rest, _ := strings.Cut(strings.TrimPrefix(hdr.Name, "./"), "/")
		if top == "" {
			top = dir
		}
		if dir != top || dir == "" {
			return nil, errors.New("the chart's files are not all in one folder")
		}
		if rest != "Chart.yaml" {
			continue
		}
		if hdr.Size > maxChartYAML {
			return nil, errors.New("the chart's Chart.yaml is too large")
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxChartYAML))
		if err != nil {
			return nil, err
		}
		chart = map[string]any{}
		if err := yaml.Unmarshal(b, &chart); err != nil {
			return nil, fmt.Errorf("invalid Chart.yaml: %w", err)
		}
	}
	if chart == nil {
		return nil, errors.New("the chart has no Chart.yaml")
	}
	name, _ := chart["name"].(string)
	version, _ := chart["version"].(string)
	if !validName(name) || !validVersion(version) {
		return nil, fmt.Errorf("the chart's Chart.yaml needs a valid name and semantic version (got %q %q)", name, version)
	}
	if name != top {
		return nil, fmt.Errorf("the chart %s is in the folder %s", name, top)
	}
	if api, _ := chart["apiVersion"].(string); api != "v1" && api != "v2" {
		return nil, fmt.Errorf("unknown chart apiVersion %q", api)
	}
	return chart, nil
}
