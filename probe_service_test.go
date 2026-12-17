package main

import (
	"bytes"
	"context"
	"errors"
	"google.golang.org/protobuf/types/known/timestamppb"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	ciliumfake "github.com/cilium/cilium/pkg/k8s/client/clientset/versioned/fake"
	"github.com/cilium/cilium/pkg/policy/api"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func TestProbeServiceRef(t *testing.T) {
	for host, want := range map[string][2]string{
		"db":                            {"db", "app"},
		"db.database":                   {"db", "database"},
		"DB.database.svc.":              {"db", "database"},
		"db.database.svc.cluster.local": {"db", "database"},
		"web.app.svc":                   {"web", "app"},
	} {
		name, ns, ok := probeServiceRef(host, "app")
		if !ok || name != want[0] || ns != want[1] {
			t.Errorf("%s: got %s/%s %v, want %s/%s", host, ns, name, ok, want[1], want[0])
		}
	}
	// nc resolves the full name in the Pod, so an unknown suffix after .svc
	// is an external host, not Service svc/ns (custom cluster domains would
	// need a flag).
	for _, host := range []string{"api.example.com", "web.app.svc.evil.com", "web.app.svc.corp.internal", "web.app.svc.cluster.local.evil.com"} {
		if _, _, ok := probeServiceRef(host, "app"); ok {
			t.Errorf("%s treated as a Service", host)
		}
	}
}

// Real-cluster regression: with socket-level load balancing Hubble reports
// the backend Pod IP and target port, with no destination names and no
// destination Service, so a Service-name probe had zero correlated flows.
func TestProbeServiceHostCorrelatesBackendsAndTargetPort(t *testing.T) {
	s, core := testProbeServer(t)
	_, err := core.CoreV1().Services("database").Create(context.Background(), &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "database"},
		Spec: corev1.ServiceSpec{ClusterIPs: []string{"10.96.0.10"}, Ports: []corev1.ServicePort{
			{Name: "pg", Port: 443, Protocol: corev1.ProtocolTCP, TargetPort: intstr.FromString("postgres")},
		}},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	name, port := "pg", int32(5432)
	_, err = core.DiscoveryV1().EndpointSlices("database").Create(context.Background(), &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Name: "db-abc", Namespace: "database", Labels: map[string]string{discoveryv1.LabelServiceName: "db"}},
		Ports:      []discoveryv1.EndpointPort{{Name: &name, Port: &port}},
		Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{"10.244.1.7"}}},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	req := testProbeReq()
	req.Host = "db.database.svc.cluster.local"
	svc, note, refuse := s.resolveProbeService(context.Background(), req)
	if svc == nil || note != "" || refuse != "" || !svc.ports[443] || !svc.ports[5432] || len(svc.addrs) != 2 {
		t.Fatalf("service not resolved: %+v %q %q", svc, note, refuse)
	}
	req.service = svc

	now := time.Now()
	backend := testProbeFlow(now)
	backend.IP.Destination = "10.244.1.7"
	backend.L4.GetTCP().DestinationPort = 5432
	clusterIP := testProbeFlow(now)
	clusterIP.IP.Destination = "10.96.0.10"
	other := testProbeFlow(now)
	other.IP.Destination = "10.244.9.9"
	otherPort := testProbeFlow(now)
	otherPort.IP.Destination = "10.244.1.7"
	otherPort.L4.GetTCP().DestinationPort = 22
	got := correlateProbeFlows([]*flowpb.Flow{backend, clusterIP, other, otherPort}, req, now.Add(-time.Second), now.Add(time.Second))
	if len(got) != 2 || got[0] != backend || got[1] != clusterIP {
		t.Fatalf("got %d correlated flows, want backend and ClusterIP only", len(got))
	}
	if r := probeFlowMismatch(other, req, now.Add(-time.Second), now.Add(time.Second)); !strings.Contains(r, "database/db") {
		t.Fatalf("debug reason does not name the Service: %q", r)
	}

	// Without a resolved Service a remapped port is never evidence.
	req.service = nil
	if got := correlateProbeFlows([]*flowpb.Flow{backend}, req, now.Add(-time.Second), now.Add(time.Second)); len(got) != 0 {
		t.Fatal("target port accepted without a Service mapping")
	}
}

func TestProbeServiceResolutionFailures(t *testing.T) {
	s, core := testProbeServer(t)
	req := testProbeReq()
	req.Host = "api.example.com"
	if svc, note, refuse := s.resolveProbeService(context.Background(), req); svc != nil || note != "" || refuse != "" {
		t.Fatal("external host resolved", svc, note, refuse)
	}
	req.Host = "missing.database"
	if svc, note, refuse := s.resolveProbeService(context.Background(), req); svc != nil || note != "" || refuse != "" {
		t.Fatal("absent Service produced a result", svc, note, refuse)
	}
	core.PrependReactor("get", "services", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "services"}, "db", errors.New("rbac"))
	})
	req.Host = "db.database"
	if svc, note, refuse := s.resolveProbeService(context.Background(), req); svc != nil || refuse != "" || !strings.Contains(note, "forbidden") {
		t.Fatal("forbidden Service read not surfaced", svc, note, refuse)
	}
}

// Real-cluster regressions (#71, #72): a Service hostname no flow can be tied
// to was accepted, so a container was injected only to end inconclusive. An
// ExternalName made nc reach the external host behind a cluster name.
func TestProbeServiceTargetsWithoutEvidenceRefused(t *testing.T) {
	s, core := testProbeServer(t)
	for _, svc := range []*corev1.Service{
		{ObjectMeta: metav1.ObjectMeta{Name: "ext", Namespace: "app"}, Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "example.com"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "app"}, Spec: corev1.ServiceSpec{ClusterIPs: []string{"10.96.0.1"}, Ports: []corev1.ServicePort{{Name: "https", Port: 443, Protocol: corev1.ProtocolTCP}}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "headless", Namespace: "app"}, Spec: corev1.ServiceSpec{ClusterIP: corev1.ClusterIPNone}},
	} {
		if _, err := core.CoreV1().Services("app").Create(context.Background(), svc, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	for host, c := range map[string]struct {
		port     int
		protocol string
		refuse   string
	}{
		"ext":      {80, "TCP", "ExternalName for example.com"},
		"api":      {80, "TCP", "has no TCP port 80 (it exposes 443/TCP)"},
		"api.app":  {443, "UDP", "has no UDP port 443"},
		"headless": {9999, "TCP", ""}, // no ports declared: any port reaches the backends
	} {
		req := testProbeReq()
		req.Host, req.Port, req.Protocol = host, c.port, c.protocol
		_, _, refuse := s.resolveProbeService(context.Background(), req)
		if c.refuse == "" && refuse != "" || !strings.Contains(refuse, c.refuse) {
			t.Errorf("%s:%d/%s: refuse %q, want containing %q", host, c.port, c.protocol, refuse, c.refuse)
		}
	}
	req := testProbeReq()
	req.Host = "ext"
	before := len(core.Actions())
	w := connectionPOST(s, req)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "Nothing was injected") {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, a := range core.Actions()[before:] {
		if a.GetSubresource() == "ephemeralcontainers" {
			t.Fatal("ExternalName target injected a container")
		}
	}
}

// One TCP connection is many trace events; they must read as one row.
func TestProbeFlowsAndSimulationRowsFolded(t *testing.T) {
	now := time.Now()
	flows := []*flowpb.Flow{}
	for i := 0; i < 9; i++ {
		f := testProbeFlow(now.Add(time.Duration(i) * time.Millisecond))
		f.Verdict = flowpb.Verdict_FORWARDED
		flows = append(flows, f)
	}
	dropped := testProbeFlow(now)
	dropped.Verdict = flowpb.Verdict_DROPPED
	folded := foldProbeFlows(append(flows, dropped))
	if len(folded) != 2 || folded[0].Count != 9 || folded[1].Count != 1 {
		t.Fatalf("flows not folded by content: %+v", folded)
	}

	s, _ := testProbeServer(t)
	s.cilium = ciliumfake.NewSimpleClientset()
	const candidate = "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: allow\n  namespace: database\nspec:\n  endpointSelector:\n    matchLabels:\n      app: server\n  ingress:\n    - fromEntities: [all]\n"
	rules, err := parseCandidateYAML(s.logger, []byte(candidate), "database")
	if err != nil {
		t.Fatal(err)
	}
	resp := connectionProbeResponse{Namespace: "app"}
	s.simulateProbe(context.Background(), rules, candidate, flows, &resp)
	if resp.Simulation == nil || len(resp.Simulation.Rows) != 1 || resp.Simulation.Rows[0].Count != 9 || resp.Simulation.Counts.Total != 9 {
		t.Fatalf("simulation rows not folded: %+v", resp.Simulation)
	}
}

// Real-cluster regression: the relay replica on a NotReady node was chosen
// (phase still Running) and every port-forward failed with the kubelet
// unreachable, although a healthy replica existed.
func TestFindHubbleRelayPodPrefersReady(t *testing.T) {
	relay := func(name string, ready corev1.ConditionStatus) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: hubbleNamespace, Labels: relayLabels()},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: ready}}},
		}
	}
	core := fake.NewSimpleClientset(relay("relay-a-dead-node", corev1.ConditionFalse), relay("relay-b", corev1.ConditionTrue))
	if got, err := findHubbleRelayPodContext(context.Background(), core); err != nil || got != "relay-b" {
		t.Fatalf("got %q %v, want the Ready replica", got, err)
	}
	core = fake.NewSimpleClientset(relay("relay-a-dead-node", corev1.ConditionFalse))
	if got, err := findHubbleRelayPodContext(context.Background(), core); err != nil || got != "relay-a-dead-node" {
		t.Fatalf("got %q %v, want the Running fallback", got, err)
	}
}

func relayLabels() map[string]string {
	k, v, _ := strings.Cut(hubbleLabel, "=")
	return map[string]string{k: v}
}

// Real-cluster regression: a toFQDNs CNP in an unrelated namespace made every
// probe simulation inconclusive. A CNP only selects endpoints in its own
// namespace, so only one in the flow's source/destination namespace counts.
func TestProbeProxyGateScopedToFlowNamespaces(t *testing.T) {
	fqdn := func(ns string) *ciliumv2.CiliumNetworkPolicy {
		return &ciliumv2.CiliumNetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "fqdn", Namespace: ns}, Spec: &api.Rule{
			EndpointSelector: api.NewESFromMatchRequirements(map[string]string{}, nil),
			Egress:           []api.EgressRule{{ToFQDNs: api.FQDNSelectorSlice{{MatchName: "example.com"}}}},
		}}
	}
	const candidate = "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: allow\n  namespace: database\nspec:\n  endpointSelector:\n    matchLabels:\n      app: server\n  ingress:\n    - fromEntities: [all]\n"
	flows := []*flowpb.Flow{testProbeFlow(time.Now())}
	for ns, wantSim := range map[string]bool{"unrelated": true, "app": false, "database": false} {
		s, _ := testProbeServer(t)
		s.cilium = ciliumfake.NewSimpleClientset(fqdn(ns))
		rules, err := parseCandidateYAML(s.logger, []byte(candidate), "database")
		if err != nil {
			t.Fatal(err)
		}
		resp := connectionProbeResponse{Namespace: "app"}
		s.simulateProbe(context.Background(), rules, candidate, flows, &resp)
		if (resp.Simulation != nil) != wantSim {
			t.Errorf("toFQDNs CNP in %s: simulated=%v, want %v (%v)", ns, resp.Simulation != nil, wantSim, resp.Warnings)
		}
	}
}

// Real-cluster regression (#70): one workload's DNS-visibility/toFQDNs
// policy withheld every probe simulation in its namespace, including Pods it
// doesn't select. Only rules selecting the flow's source or destination can
// put the probe's traffic behind the proxy.
func TestProbeProxyGateScopedToSelectedEndpoints(t *testing.T) {
	fqdn := func(app string) *ciliumv2.CiliumNetworkPolicy {
		return &ciliumv2.CiliumNetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "fqdn-" + app, Namespace: "app"}, Spec: &api.Rule{
			EndpointSelector: api.NewESFromMatchRequirements(map[string]string{"app": app}, nil),
			Egress:           []api.EgressRule{{ToFQDNs: api.FQDNSelectorSlice{{MatchName: "example.com"}}}},
		}}
	}
	ccnp := &ciliumv2.CiliumClusterwideNetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "fqdn-other"}, Spec: &api.Rule{
		EndpointSelector: api.NewESFromMatchRequirements(map[string]string{"app": "other"}, nil),
		Egress:           []api.EgressRule{{ToFQDNs: api.FQDNSelectorSlice{{MatchName: "example.com"}}}},
	}}
	const candidate = "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: allow\n  namespace: database\nspec:\n  endpointSelector:\n    matchLabels:\n      app: server\n  ingress:\n    - fromEntities: [all]\n"
	otherCandidate := candidate + "---\napiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: other\n  namespace: app\nspec:\n  endpointSelector:\n    matchLabels:\n      app: other\n  egress:\n    - toFQDNs: [{matchName: example.com}]\n"
	flows := []*flowpb.Flow{testProbeFlow(time.Now())}
	for name, c := range map[string]struct {
		objects   []runtime.Object
		candidate string
		wantSim   bool
	}{
		"CNP for another app":       {[]runtime.Object{fqdn("other")}, candidate, true},
		"CCNP for another app":      {[]runtime.Object{ccnp}, candidate, true},
		"candidate for another app": {nil, otherCandidate, true},
		"CNP for the source":        {[]runtime.Object{fqdn("client")}, candidate, false},
	} {
		s, _ := testProbeServer(t)
		s.cilium = ciliumfake.NewSimpleClientset(c.objects...)
		rules, err := parseCandidateYAML(s.logger, []byte(c.candidate), "database")
		if err != nil {
			t.Fatal(err)
		}
		resp := connectionProbeResponse{Namespace: "app"}
		s.simulateProbe(context.Background(), rules, c.candidate, flows, &resp)
		if (resp.Simulation != nil) != c.wantSim {
			t.Errorf("%s: simulated=%v, want %v (%v)", name, resp.Simulation != nil, c.wantSim, resp.Warnings)
		}
	}
}

// Real-cluster regression: an unrelated NotReady node made every probe's
// capture "incomplete" although neither endpoint ran there.
func TestProbeDownOnPath(t *testing.T) {
	now := time.Now()
	srcSide := testProbeFlow(now)
	srcSide.NodeName = "c/src-node"
	dstSide := testProbeFlow(now)
	dstSide.NodeName = "c/dst-node"
	dstSide.TraceObservationPoint = flowpb.TraceObservationPoint_TO_ENDPOINT
	down := []string{"c/dead-node"}
	if got := probeDownOnPath(down, "src-node", []*flowpb.Flow{srcSide, dstSide}); len(got) != 0 {
		t.Fatal("off-path node treated as on path", got)
	}
	if got := probeDownOnPath([]string{"c/src-node"}, "src-node", []*flowpb.Flow{srcSide, dstSide}); len(got) != 1 {
		t.Fatal("source node outage ignored")
	}
	// Destination is a Pod but only source-side events arrived: the down
	// node may be the destination's, holding an ingress drop.
	if got := probeDownOnPath(down, "src-node", []*flowpb.Flow{srcSide}); len(got) != 1 {
		t.Fatal("possible destination-node outage ignored")
	}
	if got := probeDownOnPath(down, "src-node", nil); len(got) != 1 {
		t.Fatal("outage with no evidence ignored")
	}
}

func noteText(resp connectionProbeResponse) string {
	var parts []string
	for _, n := range resp.Notes {
		parts = append(parts, n.Text)
	}
	return strings.Join(parts, " ")
}

// Every note carries a stable code the UI maps to an icon and short title.
func TestProbeNotesCarryStableCodes(t *testing.T) {
	s, _ := testProbeServer(t)
	s.cilium = ciliumfake.NewSimpleClientset()
	const candidate = "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: allow\n  namespace: database\nspec:\n  endpointSelector:\n    matchLabels:\n      app: server\n  ingress:\n    - fromEntities: [all]\n"
	rules, err := parseCandidateYAML(s.logger, []byte(candidate), "database")
	if err != nil {
		t.Fatal(err)
	}
	resp := connectionProbeResponse{Namespace: "app"}
	s.simulateProbeWithMode(context.Background(), rules, candidate, []*flowpb.Flow{testProbeFlow(time.Now())}, &resp, false)
	if len(resp.Notes) == 0 || resp.Notes[0].Code != noteAdditiveMode || resp.Notes[0].Text == "" {
		t.Fatalf("notes without codes: %+v", resp.Notes)
	}
}

// --debug is the troubleshooting path for an inconclusive test: every
// captured flow must be logged with the reason correlation accepted or
// rejected it, using the same check correlation itself uses.
func TestProbeDebugLogsCorrelationReasonPerFlow(t *testing.T) {
	prev := debugLogging
	debugLogging = true
	t.Cleanup(func() { debugLogging = prev })

	s, core := testProbeServer(t)
	var buf bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	now := time.Now()
	matched := testProbeFlow(now) // re-timed below, inside the probe window
	other := testProbeFlow(now)
	other.IP.Destination = "192.0.2.99"
	var capture *probeCapture
	s.probes.capture = func(context.Context, *uiServer, connectionProbeRequest) (*probeCapture, error) {
		capture = &probeCapture{stop: func() {}}
		return capture, nil
	}
	stored := testProbePod()
	core.PrependReactor("get", "pods", func(ktesting.Action) (bool, runtime.Object, error) { return true, stored.DeepCopy(), nil })
	core.PrependReactor("update", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		p := a.(ktesting.UpdateAction).GetObject().(*corev1.Pod)
		stored = p.DeepCopy()
		stored.Status.EphemeralContainerStatuses = []corev1.ContainerStatus{{Name: p.Spec.EphemeralContainers[0].Name, State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "Completed"}}}}
		// Flows observed while the probe runs, inside its window.
		ts := timestamppb.New(time.Now())
		matched.Time, other.Time = ts, ts
		capture.flows = []*flowpb.Flow{matched, other}
		return true, p, nil
	})
	req := testProbeReq()
	req.Protocol = "TCP"
	if w := connectionPOST(s, req); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	logs := buf.String()
	for _, want := range []string{
		`msg="probe captured flow"`,
		`result=correlated`,
		`result="destination IP differs`,
		`msg="probe flow correlation complete"`,
		`rawCaptured=2 correlated=1`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("debug log missing %q:\n%s", want, logs)
		}
	}
}

// --hubble-namespace decides where hubble-relay is looked up: Cilium's own
// default (kube-system) unless told otherwise. A relay in another namespace
// must not be found by accident, and the error must name the flag.
func TestFindHubbleRelayPodUsesHubbleNamespace(t *testing.T) {
	saved := hubbleNamespace
	t.Cleanup(func() { hubbleNamespace = saved })

	relay := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "relay", Namespace: "cilium-system", Labels: relayLabels()},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
	}
	core := fake.NewSimpleClientset(relay)

	hubbleNamespace = defaultHubbleNamespace
	if defaultHubbleNamespace != "kube-system" {
		t.Fatalf("default hubble namespace = %q, want Cilium's own default kube-system", defaultHubbleNamespace)
	}
	_, err := findHubbleRelayPodContext(context.Background(), core)
	if err == nil || !strings.Contains(err.Error(), "kube-system") || !strings.Contains(err.Error(), "--hubble-namespace") {
		t.Fatalf("relay only in cilium-system, default namespace: got err %v, want one naming kube-system and --hubble-namespace", err)
	}

	hubbleNamespace = "cilium-system"
	if got, err := findHubbleRelayPodContext(context.Background(), core); err != nil || got != "relay" {
		t.Fatalf("--hubble-namespace cilium-system: got %q %v, want the relay there", got, err)
	}

	hubbleNamespace = ""
	if _, err := findHubbleRelayPodContext(context.Background(), core); err == nil {
		t.Fatalf("empty --hubble-namespace must be an error, not a cluster-wide pod list")
	}
}
