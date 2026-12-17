package main

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/option"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// restoreIPFamilies undoes a test's apply(): option.Config is process-global.
func restoreIPFamilies(t *testing.T) {
	v4, v6 := option.Config.EnableIPv4, option.Config.EnableIPv6
	t.Cleanup(func() { option.Config.EnableIPv4, option.Config.EnableIPv6 = v4, v6 })
}

// Real-cluster regression (#69): on an IPv4-only cluster (the chart
// default) Hubble labels world traffic reserved:world, but the engine kept
// Cilium's dual-stack defaults, so toCIDR 0.0.0.0/0 selected only
// reserved:world-ipv4 and read all-internet-allowed traffic as NEWLY_DROPPED.
func TestIPFamiliesDecideWorldLabelOfCIDRRules(t *testing.T) {
	restoreIPFamilies(t)
	logger := slog.Default()
	src := &flowpb.Endpoint{Identity: 3000, Labels: []string{"k8s:app=server", "k8s:io.kubernetes.pod.namespace=chase"}}
	world := func(id uint32, lbl string) *flowpb.Flow {
		// An IP outside every non-zero prefix below: these cases are about
		// the world label, not about a CIDR the peer has no cidr: label for.
		return &flowpb.Flow{Source: src, Destination: &flowpb.Endpoint{Identity: id, Labels: []string{lbl}}, IP: &flowpb.IP{Destination: "1.1.1.1"},
			L4: &flowpb.Layer4{Protocol: &flowpb.Layer4_TCP{TCP: &flowpb.TCP{DestinationPort: 80}}}}
	}
	plainWorld := world(uint32(identity.ReservedIdentityWorld), "reserved:world")
	worldV4 := world(uint32(identity.ReservedIdentityWorldIPv4), "reserved:world-ipv4")
	for name, c := range map[string]struct {
		v4, v6     bool
		flow       *flowpb.Flow
		candidate  string
		wantChange string
	}{
		"IPv4-only, toCIDR 0/0":           {true, false, plainWorld, "toCIDR: [0.0.0.0/0]", "UNCHANGED"},
		"IPv4-only, toCIDRSet 0/0 except": {true, false, plainWorld, "toCIDRSet: [{cidr: 0.0.0.0/0, except: [172.19.0.4/32]}]", "UNCHANGED"},
		"dual-stack, toCIDR 0/0":          {true, true, worldV4, "toCIDR: [0.0.0.0/0]", "UNCHANGED"},
		"IPv4-only, toCIDR 10/8":          {true, false, plainWorld, "toCIDR: [10.0.0.0/8]", "NEWLY_DROPPED"},
	} {
		t.Run(name, func(t *testing.T) {
			ipFamilies{IPv4: &c.v4, IPv6: &c.v6}.apply()
			// Policies are parsed after apply, as every command does.
			rules, err := parseCandidateYAML(logger, []byte("apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: {name: x, namespace: chase}\nspec:\n  endpointSelector: {matchLabels: {app: server}}\n  egress:\n    - "+c.candidate+"\n"), "")
			if err != nil {
				t.Fatal(err)
			}
			b, _ := newVerdictEngine(logger, nil, identity.IdentityMap{})
			defer b.close(logger)
			cand, _ := newVerdictEngine(logger, rules, identity.IdentityMap{})
			defer cand.close(logger)
			row := judgeFlow(logger, b, cand, c.flow, &verdictCounts{}, true)
			if row == nil || row.change != c.wantChange {
				t.Fatalf("got %+v, want %s", row, c.wantChange)
			}
		})
	}
}

func TestReadIPFamiliesFromCiliumConfig(t *testing.T) {
	restoreIPFamilies(t)
	cm := func(data map[string]string) *fake.Clientset {
		return fake.NewSimpleClientset(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "cilium-config", Namespace: hubbleNamespace}, Data: data})
	}
	f, err := readIPFamilies(context.Background(), cm(map[string]string{"enable-ipv4": "true", "enable-ipv6": "false"}))
	if err != nil || !*f.IPv4 || *f.IPv6 {
		t.Fatalf("IPv4-only read as %+v, %v", f, err)
	}
	// An absent key is the agent's own default: enabled.
	if f, err = readIPFamilies(context.Background(), cm(map[string]string{})); err != nil || !*f.IPv4 || !*f.IPv6 {
		t.Fatalf("unset keys read as %+v, %v", f, err)
	}
	f, w := applyClusterIPFamilies(context.Background(), fake.NewSimpleClientset())
	if f.IPv4 != nil || !strings.Contains(w, "cilium-config") || !strings.Contains(w, "dual-stack") || !option.Config.EnableIPv4 || !option.Config.EnableIPv6 {
		t.Fatalf("unreadable ConfigMap: families %+v, warning %q", f, w)
	}
}

// record writes the families into the capture header, so verdict
// --flows-file and generate judge world traffic as the cluster labelled it.
func TestCaptureCarriesIPFamilies(t *testing.T) {
	restoreIPFamilies(t)
	v4, v6 := true, false
	var buf bytes.Buffer
	buf.WriteString(`{"kind":"` + captureHeaderKind + `","version":1,"namespace":"chase","ipFamilies":{"ipv4":true,"ipv6":false}}` + "\n")
	c, err := decodeCapture(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if c.header.IPFamilies == nil || *c.header.IPFamilies.IPv4 != v4 || *c.header.IPFamilies.IPv6 != v6 {
		t.Fatalf("header families: %+v", c.header.IPFamilies)
	}
	if w := applyCaptureIPFamilies(c); w != "" || !option.Config.EnableIPv4 || option.Config.EnableIPv6 {
		t.Fatalf("capture families not applied: %q", w)
	}
	option.Config.EnableIPv6 = true
	if n := captureFamilyNote(c); !strings.Contains(n, "enable-ipv6=false") {
		t.Fatalf("mismatch not noted: %q", n)
	}
	if w := applyCaptureIPFamilies(&capture{}); !strings.Contains(w, "no recorded IP families") {
		t.Fatalf("old capture: %q", w)
	}
}
