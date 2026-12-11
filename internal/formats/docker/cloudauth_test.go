// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestRegistryImageMapsDockerHub(t *testing.T) {
	for _, c := range []struct{ host, image, wantHost, wantImage string }{
		{"docker.io", "nginx", "registry-1.docker.io", "library/nginx"},
		{"index.docker.io", "busybox", "registry-1.docker.io", "library/busybox"},
		{"registry-1.docker.io", "bitnami/redis", "registry-1.docker.io", "bitnami/redis"},
		{"docker.io", "library/alpine", "registry-1.docker.io", "library/alpine"},
		{"mcr.microsoft.com", "dotnet/runtime", "mcr.microsoft.com", "dotnet/runtime"},
		{"ghcr.io", "busybox", "ghcr.io", "busybox"},
	} {
		h, i := registryImage(c.host, c.image)
		if h != c.wantHost || i != c.wantImage {
			t.Errorf("registryImage(%s, %s) = %s, %s", c.host, c.image, h, i)
		}
	}
}

func TestECRHostRegion(t *testing.T) {
	for host, want := range map[string]string{
		"123456789012.dkr.ecr.eu-west-1.amazonaws.com":             "eu-west-1",
		"123456789012.dkr.ecr-fips.us-gov-west-1.amazonaws.com":    "us-gov-west-1",
		"123456789012.dkr.ecr.cn-north-1.amazonaws.com.cn":         "cn-north-1",
		"123456789012.dkr.ecr.eu-west-1.amazonaws.com:443":         "eu-west-1",
		"123456789012.dkr-ecr.eu-west-1.on.aws":                    "eu-west-1",
		"123456789012.dkr-ecr-fips.us-east-1.on.aws:443":           "us-east-1",
		"registry.example.org":                                     "",
		"123456789012.dkr.ecr.eu-west-1.amazonaws.com.example.org": "",
	} {
		if got := ecrRegion(host); got != want {
			t.Errorf("region of %s = %q, want %q", host, got, want)
		}
	}
}

func TestJWTExpiry(t *testing.T) {
	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":4102444800}`))
	if got := jwtExpiry("h."+claims+".s", time.Hour); !got.Equal(time.Unix(4102444800, 0)) {
		t.Errorf("jwtExpiry = %v", got)
	}
	if got := time.Until(jwtExpiry("opaque", time.Hour)); got < 59*time.Minute || got > time.Hour {
		t.Errorf("default expiry in %v", got)
	}
}
