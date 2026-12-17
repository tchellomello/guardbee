package main

import (
	"log/slog"
	"strings"
	"testing"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/policy/api"
)

const cidrServerPolicy = `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: server-egress, namespace: chase}
spec:
  endpointSelector: {matchLabels: {app: server}}
  egress:
`

func cidrJudge(t *testing.T, baselineEgress, candidateEgress string, f *flowpb.Flow) string {
	t.Helper()
	logger := slog.Default()
	ids := identity.IdentityMap{engineNID(f.Source): labels.ParseLabelArray(f.Source.Labels...)}
	engine := func(egress string) *verdictEngine {
		var rules []*api.Rule
		if egress != "" {
			r, err := parseCandidateYAML(logger, []byte(cidrServerPolicy+egress), "")
			if err != nil {
				t.Fatal(err)
			}
			rules = r
		}
		e, _ := newVerdictEngine(logger, rules, ids)
		t.Cleanup(func() { e.close(logger) })
		return e
	}
	row := judgeFlow(logger, engine(baselineEgress), engine(candidateEgress), f, &verdictCounts{}, true)
	if row == nil {
		return "NOT_SIMULATED"
	}
	return row.change
}

func cidrWorldFlow(ip string, dstLabels ...string) *flowpb.Flow {
	id := uint32(identity.ReservedIdentityWorld)
	if len(dstLabels) > 1 {
		id = uint32(identity.IdentityScopeLocal | 7)
	}
	return &flowpb.Flow{
		Source:      &flowpb.Endpoint{Identity: 3000, Labels: []string{"k8s:app=server", "k8s:io.kubernetes.pod.namespace=chase"}},
		Destination: &flowpb.Endpoint{Identity: id, Labels: dstLabels},
		IP:          &flowpb.IP{Destination: ip},
		L4:          &flowpb.Layer4{Protocol: &flowpb.Layer4_TCP{TCP: &flowpb.TCP{DestinationPort: 80}}},
	}
}

// Real-cluster regression (#68): with no live policy naming 172.19.0.4,
// Hubble labels it plain reserved:world, and a new egressDeny toCIDR for it
// read UNCHANGED, so --fail-on-dropped passed a candidate that blocks the
// traffic. Each row is the matrix in the issue; withheld where the engine
// can't see the prefix, judged everywhere it can.
func TestCIDRCandidateWithoutCIDRLabel(t *testing.T) {
	plain := cidrWorldFlow("172.19.0.4", "reserved:world")
	labelled32 := cidrWorldFlow("172.19.0.4", "cidr:172.19.0.4/32", "reserved:world")
	labelled16 := cidrWorldFlow("172.19.0.4", "cidr:172.19.0.0/16", "reserved:world")
	other := cidrWorldFlow("1.1.1.1", "reserved:world")
	for name, c := range map[string]struct {
		candidate string
		flow      *flowpb.Flow
		want      string
	}{
		// The deny the issue is about: withheld, never a reassuring UNCHANGED.
		"deny /32, unlabelled":     {"    - toEntities: [all]\n  egressDeny: [{toCIDR: [172.19.0.4/32]}]\n", plain, "NOT_SIMULATED"},
		"deny /32, /16 label only": {"    - toEntities: [all]\n  egressDeny: [{toCIDR: [172.19.0.4/32]}]\n", labelled16, "NOT_SIMULATED"},
		"deny /32, /32 label":      {"    - toEntities: [all]\n  egressDeny: [{toCIDR: [172.19.0.4/32]}]\n", labelled32, "NEWLY_DROPPED"},
		"deny /32, other IP":       {"    - toEntities: [all]\n  egressDeny: [{toCIDR: [172.19.0.4/32]}]\n", other, "UNCHANGED"},
		"allow /32, unlabelled":    {"    - toCIDR: [172.19.0.4/32]\n", plain, "NOT_SIMULATED"},
		"allow /32, /32 label":     {"    - toCIDR: [172.19.0.4/32]\n", labelled32, "UNCHANGED"},
		// Coarser than the label the agent allocated: containment matching
		// is faithful, so these stay judged.
		"allow /16, /32 label":        {"    - toCIDR: [172.19.0.0/16]\n", labelled32, "UNCHANGED"},
		"allow /32, other IP dropped": {"    - toCIDR: [172.19.0.4/32]\n", other, "NEWLY_DROPPED"},
		"except /32, unlabelled":      {"    - toCIDRSet: [{cidr: 0.0.0.0/0, except: [172.19.0.4/32]}]\n", plain, "NOT_SIMULATED"},
		"except /32, /32 label":       {"    - toCIDRSet: [{cidr: 0.0.0.0/0, except: [172.19.0.4/32]}]\n", labelled32, "NEWLY_DROPPED"},
		"toEntities world unaffected": {"    - toEntities: [world]\n", plain, "UNCHANGED"},
	} {
		if got := cidrJudge(t, "", c.candidate, c.flow); got != c.want {
			t.Errorf("%s: got %s, want %s", name, got, c.want)
		}
	}
}

// A CIDR rule for another workload doesn't hide this one's verdict, and a
// live baseline CIDR rule hits the same blind spot as a candidate one.
func TestCIDRGateScopedAndCoversBaseline(t *testing.T) {
	plain := cidrWorldFlow("172.19.0.4", "reserved:world")
	other := strings.Replace(cidrServerPolicy, "app: server", "app: other", 1) + "    - toCIDR: [172.19.0.4/32]\n"
	logger := slog.Default()
	rules, err := parseCandidateYAML(logger, []byte(other+"---\n"+cidrServerPolicy+"    - toEntities: [cluster]\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	ids := identity.IdentityMap{engineNID(plain.Source): labels.ParseLabelArray(plain.Source.Labels...)}
	b, _ := newVerdictEngine(logger, nil, ids)
	defer b.close(logger)
	c, _ := newVerdictEngine(logger, rules, ids)
	defer c.close(logger)
	if row := judgeFlow(logger, b, c, plain, &verdictCounts{}, true); row == nil || row.change != "NEWLY_DROPPED" {
		t.Fatalf("another workload's toCIDR hid this drop: %+v", row)
	}
	if got := cidrJudge(t, "    - toCIDR: [172.19.0.4/32]\n", "    - toEntities: [all]\n", plain); got != "NOT_SIMULATED" {
		t.Fatalf("baseline toCIDR on an unlabelled IP: got %s, want NOT_SIMULATED", got)
	}
}
