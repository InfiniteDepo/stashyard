// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"encoding/json"
	"fmt"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
	"github.com/infinitedepo/stashyard/terraform/provider/internal/client"
)

// The repository API replaces a definition whole (PUT), so a field the provider does not model would be cleared by
// every update: that is how local.replication and local.replica were lost before the provider modelled them. An
// update therefore reads the definition first and sends back, as the server wrote them, the fields the provider
// does not manage, merged into what it does manage (read-modify-write). The server reads and writes repositories
// with the same type, so what it returns it accepts.
//
// managedRepositoryFields names the fields the provider manages (the JSON names): those it sends as the
// configuration says, a field left out of the configuration being cleared. Every other field is kept. A field with
// children is merged field by field where both the request and the server's definition hold it; a field without
// (nil) is managed whole. TestManagedRepositoryFieldsExist keeps the names in step with the API models; a field the
// provider starts to model must be added here, or removing it from a configuration would not clear it.
type fieldTree map[string]fieldTree

var managedRepositoryFields = fieldTree{
	"name": nil, "format": nil, "kind": nil, "description": nil, "anonymousRead": nil, "createdAt": nil, "updatedAt": nil,
	"local": {
		"allowOverwrite": nil, "overwriteRules": nil, "maxUploadSize": nil, "versionPolicy": nil, "distribution": nil,
		"exportTargets": nil,
		"quota":         {"softBytes": nil, "hardBytes": nil, "softArtifacts": nil, "hardArtifacts": nil},
		"replication":   {"enabled": nil, "peers": nil},
		"replica":       {"peer": nil, "repository": nil, "include": nil, "exclude": nil},
	},
	"remote": {
		"url": nil, "username": nil, "password": nil, "passwordSet": nil, "offline": nil, "metadataTTL": nil,
		"timeout": nil, "rateLimitWait": nil, "include": nil, "exclude": nil, "distribution": nil, "fileHosts": nil,
		"sumdbKeys": nil,
		"cloudAuth": {"type": nil, "region": nil, "roleARN": nil, "externalID": nil, "tenantID": nil},
	},
	"virtual": {"members": nil, "defaultDeploy": nil},
	"vulnerabilities": {"mode": nil, "severities": nil, "fixedOnly": nil, "licenses": {"allow": nil, "deny": nil},
		"minAge": nil},
	"cleanup": {"enabled": nil, "schedule": {"at": nil, "every": nil}, "rules": nil, "default": nil,
		"trash": {"enabled": nil, "retention": nil}},
}

// kindBlocks are made in the request when only unmanaged fields of theirs are kept: they have no required fields.
var kindBlocks = map[string]bool{"local": true, "remote": true, "virtual": true}

// preserveUnmanaged returns the request body of an update: in, with the fields of cur (the server's definition)
// that the provider does not manage.
func preserveUnmanaged(in *apimodel.Repository, cur map[string]any) (map[string]any, error) {
	return preserveFields(in, cur, managedRepositoryFields)
}

// preserveFields returns in as a document, with the fields of cur that managed does not name.
func preserveFields(in any, cur map[string]any, managed fieldTree) (map[string]any, error) {
	data, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	// Numbers stay json.Number: a float64 would round integers above 2^53 (sizes, quotas).
	out, err := client.DecodeDocument(data)
	if err != nil {
		return nil, fmt.Errorf("encoding the request: %w", err)
	}
	mergeUnmanaged(out, cur, managed, true)
	return out, nil
}

func mergeUnmanaged(out, cur map[string]any, managed fieldTree, top bool) {
	for k, v := range cur {
		sub, ok := managed[k]
		if !ok {
			if _, set := out[k]; !set {
				out[k] = v
			}
			continue
		}
		curObj, isObj := v.(map[string]any)
		if sub == nil || !isObj {
			continue
		}
		outObj, has := out[k].(map[string]any)
		if !has {
			if _, set := out[k]; set || !top || !kindBlocks[k] {
				continue
			}
			outObj = map[string]any{}
			mergeUnmanaged(outObj, curObj, sub, false)
			if len(outObj) > 0 {
				out[k] = outObj
			}
			continue
		}
		mergeUnmanaged(outObj, curObj, sub, false)
	}
}
