// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// planner plans changes of one resource type through the provider server, as Terraform asks for them.
type planner struct {
	t        *testing.T
	srv      tfprotov6.ProviderServer
	typeName string
	typ      tftypes.Object
	computed map[string]bool // Computed attributes: a null in the configuration proposes the state's value
}

func newPlanner(t *testing.T, typeName string) *planner {
	t.Helper()
	srv, err := providerserver.NewProtocol6WithError(New("test")())()
	if err != nil {
		t.Fatal(err)
	}
	schemas, err := srv.GetProviderSchema(context.Background(), &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	s := schemas.ResourceSchemas[typeName]
	p := &planner{t: t, srv: srv, typeName: typeName, typ: s.ValueType().(tftypes.Object), computed: map[string]bool{}}
	for _, a := range s.Block.Attributes {
		p.computed[a.Name] = a.Computed
	}
	return p
}

func (p *planner) str(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }

func (p *planner) boolean(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }

func (p *planner) strSet(s ...string) tftypes.Value {
	vals := []tftypes.Value{}
	for _, e := range s {
		vals = append(vals, p.str(e))
	}
	return tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, vals)
}

// private encodes provider private state as the framework stores it.
func private(kv map[string]string) []byte {
	m := map[string][]byte{}
	for k, v := range kv {
		m[k] = []byte(v)
	}
	b, _ := json.Marshal(m)
	return b
}

// plan plans config over state (both attribute maps; unset attributes are null; a nil state plans a create) with the private state priv. It
// returns the response, failing the test on a protocol error.
func (p *planner) plan(state, config map[string]tftypes.Value, priv []byte) *tfprotov6.PlanResourceChangeResponse {
	p.t.Helper()
	proposed := map[string]tftypes.Value{}
	for k := range p.typ.AttributeTypes {
		if v, ok := config[k]; ok {
			proposed[k] = v
		} else if v, ok := state[k]; ok && p.computed[k] {
			proposed[k] = v
		}
	}
	dv := func(vals map[string]tftypes.Value) *tfprotov6.DynamicValue {
		d, err := tfprotov6.NewDynamicValue(p.typ, withNulls(p.typ, vals))
		if err != nil {
			p.t.Fatal(err)
		}
		return &d
	}
	prior := dv(state)
	if state == nil { // a create
		d, err := tfprotov6.NewDynamicValue(p.typ, tftypes.NewValue(p.typ, nil))
		if err != nil {
			p.t.Fatal(err)
		}
		prior = &d
	}
	resp, err := p.srv.PlanResourceChange(context.Background(), &tfprotov6.PlanResourceChangeRequest{
		TypeName: p.typeName, PriorState: prior, ProposedNewState: dv(proposed), Config: dv(config), PriorPrivate: priv,
	})
	if err != nil {
		p.t.Fatal(err)
	}
	return resp
}

// replaces returns the top-level attributes the plan replaces the resource for.
func replaces(resp *tfprotov6.PlanResourceChangeResponse) []string {
	var out []string
	for _, ap := range resp.RequiresReplace {
		if steps := ap.Steps(); len(steps) > 0 {
			if a, ok := steps[0].(tftypes.AttributeName); ok {
				out = append(out, string(a))
				continue
			}
		}
		out = append(out, ap.String())
	}
	return out
}

// diagnostics renders the diagnostics of a response, one per line.
func diagnostics(ds []*tfprotov6.Diagnostic) string {
	var b strings.Builder
	for _, d := range ds {
		b.WriteString(d.Severity.String() + ": " + d.Summary + ": " + d.Detail + "\n")
	}
	return b.String()
}
