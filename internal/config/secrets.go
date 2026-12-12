// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/keyvault"
)

// SecretResolver returns the value a secret reference names.
type SecretResolver func(ctx context.Context, ref string) (string, error)

// secretTimeout bounds reading every referenced secret at startup.
const secretTimeout = time.Minute

// resolveSecrets replaces every string setting that is a Key Vault reference ("keyvault:https://..."), from the
// file or the environment, with the secret's value. resolve is created only if there is a reference.
func resolveSecrets(cfg *Config, resolve SecretResolver) error {
	var refs []secretField
	collectRefs(reflect.ValueOf(cfg).Elem(), "", &refs)
	if len(refs) == 0 {
		return nil
	}
	if resolve == nil {
		resolve = keyvault.New(nil, nil, cfg.Secrets.KeyVaultHostSuffix).Resolve
	}
	ctx, cancel := context.WithTimeout(context.Background(), secretTimeout)
	defer cancel()
	cache := map[string]string{}
	for _, f := range refs {
		ref := f.v.String()
		v, ok := cache[ref]
		if !ok {
			var err error
			if v, err = resolve(ctx, ref); err != nil {
				return fmt.Errorf("%s: %w", f.path, err)
			}
			cache[ref] = v
		}
		f.v.SetString(v)
	}
	return nil
}

type secretField struct {
	path string
	v    reflect.Value
}

// collectRefs finds settable strings holding a reference, naming each by its YAML path.
func collectRefs(v reflect.Value, path string, out *[]secretField) {
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() && keyvault.IsReference(v.String()) {
			*out = append(*out, secretField{path, v})
		}
	case reflect.Pointer:
		if !v.IsNil() {
			collectRefs(v.Elem(), path, out)
		}
	case reflect.Struct:
		t := v.Type()
		for i := range t.NumField() {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
			if name == "-" {
				continue
			}
			if name == "" {
				name = f.Name
			}
			if path != "" {
				name = path + "." + name
			}
			collectRefs(v.Field(i), name, out)
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			collectRefs(v.Index(i), path+"["+strconv.Itoa(i)+"]", out)
		}
	default:
	}
}
