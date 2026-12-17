package main

// The generator is GuardBee's own code, so its tests check it with
// Cilium's engine: every policy it produces must keep allowing the flows it
// came from (TestGenerateSelfCheckHoldsForRandomTraffic), and the self-check
// must actually catch a generator that gets a peer wrong
// (TestSelfCheckCatchesMissingPeerNamespace) — a check that passes either
// way protects nothing.

import (
	"fmt"
	"log/slog"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/policy/api"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

var genT0 = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

type genEP struct {
	id     uint32
	ns     string
	labels []string // without the namespace label, added for pods
	ip     string
}

func podEP(id uint32, ns string, labels ...string) genEP {
	return genEP{id: id, ns: ns, labels: labels, ip: fmt.Sprintf("10.0.%d.%d", id/256%256, id%256)}
}

func (e genEP) endpoint() *flowpb.Endpoint {
	lbls := append([]string(nil), e.labels...)
	if e.ns != "" {
		lbls = append(lbls, "k8s:io.kubernetes.pod.namespace="+e.ns, "k8s:io.cilium.k8s.policy.cluster=default")
	}
	ep := &flowpb.Endpoint{Identity: e.id, Namespace: e.ns, Labels: lbls}
	if e.ns != "" && len(e.labels) > 0 {
		// Real pod endpoints carry their name; rows render with it.
		_, v, _ := strings.Cut(e.labels[0], "=")
		ep.PodName = fmt.Sprintf("%s-%d", v, e.id)
	}
	return ep
}

var (
	epCheckout = podEP(1000, "shop", "k8s:app=checkout", "k8s:pod-template-hash=7d9f", "k8s:io.cilium.k8s.policy.serviceaccount=checkout")
	epFrontend = podEP(1001, "shop", "k8s:app.kubernetes.io/name=frontend", "k8s:pod-template-hash=55aa", "k8s:io.cilium.k8s.policy.serviceaccount=frontend")
	epPostgres = podEP(1002, "db", "k8s:app.kubernetes.io/name=postgres", "k8s:statefulset.kubernetes.io/pod-name=postgres-0", "k8s:io.cilium.k8s.policy.serviceaccount=postgres")
	epKubeDNS  = podEP(1003, "kube-system", "k8s:k8s-app=kube-dns", "k8s:io.cilium.k8s.policy.serviceaccount=coredns")
	// A CronJob pod: only churning labels besides its service account.
	epReport = podEP(1004, "shop", "k8s:batch.kubernetes.io/job-name=report-2912", "k8s:job-name=report-2912", "k8s:controller-uid=abc", "k8s:io.cilium.k8s.policy.serviceaccount=report")
	epHost   = genEP{id: uint32(identity.ReservedIdentityHost), labels: []string{"reserved:host"}, ip: "192.168.1.10"}
	epWorld  = genEP{id: uint32(identity.ReservedIdentityWorld), labels: []string{"reserved:world"}, ip: "203.0.113.7"}
	epAPI    = genEP{id: uint32(identity.ReservedIdentityKubeAPIServer), labels: []string{"reserved:kube-apiserver", "reserved:remote-node"}, ip: "192.168.1.1"}
)

func genFlow(at time.Duration, src, dst genEP, proto string, port uint32) *flowpb.Flow {
	f := &flowpb.Flow{
		Time:        timestamppb.New(genT0.Add(at)),
		Verdict:     flowpb.Verdict_FORWARDED,
		Source:      src.endpoint(),
		Destination: dst.endpoint(),
		IP:          &flowpb.IP{Source: src.ip, Destination: dst.ip},
		IsReply:     wrapperspb.Bool(false),
	}
	switch proto {
	case "TCP":
		f.L4 = &flowpb.Layer4{Protocol: &flowpb.Layer4_TCP{TCP: &flowpb.TCP{SourcePort: 40000, DestinationPort: port}}}
	case "UDP":
		f.L4 = &flowpb.Layer4{Protocol: &flowpb.Layer4_UDP{UDP: &flowpb.UDP{SourcePort: 40000, DestinationPort: port}}}
	case "ICMP":
		f.L4 = &flowpb.Layer4{Protocol: &flowpb.Layer4_ICMPv4{ICMPv4: &flowpb.ICMPv4{Type: 8}}}
	}
	return f
}

// labScenario is checkout's traffic over an hour: called by the frontend
// and kubelet probes, calling postgres in another namespace, DNS, the
// apiserver and an external API — plus a reply, a drop and an ICMP ping
// that must not become rules.
func labScenario() []*flowpb.Flow {
	var flows []*flowpb.Flow
	for i := 0; i < 12; i++ {
		at := time.Duration(i) * 5 * time.Minute
		flows = append(flows,
			genFlow(at, epFrontend, epCheckout, "TCP", 8080),
			genFlow(at+time.Second, epHost, epCheckout, "TCP", 8080),
			genFlow(at+2*time.Second, epCheckout, epPostgres, "TCP", 5432),
			genFlow(at+3*time.Second, epCheckout, epKubeDNS, "UDP", 53),
			genFlow(at+4*time.Second, epCheckout, epWorld, "TCP", 443),
			genFlow(at+5*time.Second, epCheckout, epAPI, "TCP", 6443),
		)
	}
	reply := genFlow(30*time.Second, epCheckout, epFrontend, "TCP", 40000)
	reply.IsReply = wrapperspb.Bool(true)
	drop := genFlow(40*time.Second, epCheckout, epFrontend, "TCP", 9999)
	drop.Verdict = flowpb.Verdict_DROPPED
	flows = append(flows, reply, drop, genFlow(50*time.Second, epCheckout, epFrontend, "ICMP", 0))
	return flows
}

func genOpts(t *testing.T, selector string) generateOptions {
	t.Helper()
	s, err := parseSubjectSelector("shop", selector)
	if err != nil {
		t.Fatal(err)
	}
	return generateOptions{subject: s, direction: "both"}
}

func mustGenerate(t *testing.T, flows []*flowpb.Flow, opts generateOptions) *generateResult {
	t.Helper()
	res, err := generatePolicy(slog.Default(), flows, nil, nil, opts)
	if err != nil {
		t.Fatalf("generatePolicy: %v", err)
	}
	return res
}

func TestGenerateLabScenario(t *testing.T) {
	res := mustGenerate(t, labScenario(), genOpts(t, "app=checkout"))
	if !res.SelfCheck.Passed {
		t.Fatalf("self-check failed: %v\n%s", res.SelfCheck.NewlyDropped, res.YAML)
	}
	for _, want := range []string{
		`name: "app-checkout-generated"`,
		`namespace: "shop"`,
		"  ingress:\n",
		"  egress:\n",
		// Cross-namespace peer: namespace label plus its name, never the
		// statefulset pod-name.
		`"io.kubernetes.pod.namespace": "db"`,
		`"app.kubernetes.io/name": "postgres"`,
		`"k8s-app": "kube-dns"`,
		"- fromEntities:\n        - \"host\"",
		"- toEntities:\n        - \"kube-apiserver\"",
		"- toEntities:\n        - \"world\"",
		"narrow it (toFQDNs/toCIDR) by hand",
		`port: "5432"`,
		"protocol: UDP",
	} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("policy lacks %q:\n%s", want, res.YAML)
		}
	}
	for _, bad := range []string{"pod-template-hash", "statefulset.kubernetes.io", "9999", "remote-node", "203.0.113.7"} {
		if strings.Contains(res.YAML, bad) {
			t.Errorf("policy must not contain %q:\n%s", bad, res.YAML)
		}
	}
	if len(res.Dropped) != 1 || res.Dropped[0].Port != 9999 {
		t.Errorf("dropped-today traffic should be listed apart, got %+v", res.Dropped)
	}
	if res.Skipped["reply"] != 1 || res.Skipped["not TCP/UDP (no rule generated)"] != 1 {
		t.Errorf("skipped = %v", res.Skipped)
	}
	if !res.Holdout.Ran || len(res.Holdout.NewlyDropped) != 0 || res.NewEdgesInTail != 0 {
		t.Errorf("steady traffic should pass the holdout and be saturated: %+v, new in tail %d", res.Holdout, res.NewEdgesInTail)
	}
}

func TestGenerateIsDeterministic(t *testing.T) {
	flows := labScenario()
	want := mustGenerate(t, flows, genOpts(t, "app=checkout")).YAML
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 5; i++ {
		shuffled := append([]*flowpb.Flow(nil), flows...)
		r.Shuffle(len(shuffled), func(a, b int) { shuffled[a], shuffled[b] = shuffled[b], shuffled[a] })
		if got := mustGenerate(t, shuffled, genOpts(t, "app=checkout")).YAML; got != want {
			t.Fatalf("output depends on flow order:\n%s\nvs\n%s", got, want)
		}
	}
}

// A generator that forgets the namespace on a cross-namespace peer writes a
// rule that silently matches only the policy's own namespace. The
// self-check must refuse it.
func TestSelfCheckCatchesMissingPeerNamespace(t *testing.T) {
	opts := genOpts(t, "app=checkout")
	res := mustGenerate(t, labScenario(), opts)
	broken := strings.Replace(res.YAML, `            "io.kubernetes.pod.namespace": "db"`+"\n", "", 1)
	if broken == res.YAML {
		t.Fatal("seed did not apply")
	}
	rules, err := parseCandidateYAML(slog.Default(), []byte(broken), "shop")
	if err != nil {
		t.Fatal(err)
	}
	m, err := newSubjectMatcher(slog.Default(), opts.subject)
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	used, _, _, err := classify(m, labScenario(), opts)
	if err != nil {
		t.Fatal(err)
	}
	check, err := judgeAgainst(slog.Default(), nil, nil, rules, used, opts)
	if err != nil {
		t.Fatal(err)
	}
	if check.Passed || len(check.NewlyDropped) == 0 || !strings.Contains(check.NewlyDropped[0], "-> db/postgres-1002 TCP:5432") {
		t.Fatalf("self-check missed a peer scoped to the wrong namespace: %+v", check)
	}
}

// Property: whatever the traffic, the policy generated from it keeps it
// allowed. Pools mix label styles (churning only, service account only,
// cross-namespace), entities and world, both protocols and directions.
func TestGenerateSelfCheckHoldsForRandomTraffic(t *testing.T) {
	pool := []genEP{epFrontend, epPostgres, epKubeDNS, epReport, epHost, epWorld, epAPI,
		podEP(1010, "shop", "k8s:tier=cache", "k8s:pod-template-hash=1"),
		podEP(1011, "other", "k8s:app=x", "k8s:io.cilium.k8s.policy.serviceaccount=x"),
		podEP(1012, "shop", "k8s:app=checkout", "k8s:version=v2"), // a second checkout identity
	}
	subjects := []genEP{epCheckout, pool[len(pool)-1]}
	for seed := int64(0); seed < 40; seed++ {
		r := rand.New(rand.NewSource(seed))
		var flows []*flowpb.Flow
		for i := 0; i < 30; i++ {
			s, p := subjects[r.Intn(len(subjects))], pool[r.Intn(len(pool))]
			proto := []string{"TCP", "UDP"}[r.Intn(2)]
			port := uint32(1 + r.Intn(3)*1000)
			at := time.Duration(r.Intn(3600)) * time.Second
			if r.Intn(2) == 0 {
				flows = append(flows, genFlow(at, s, p, proto, port))
			} else if p.ns != "" || p.id == epHost.id || p.id == epWorld.id {
				flows = append(flows, genFlow(at, p, s, proto, port))
			}
		}
		opts := genOpts(t, "app=checkout")
		opts.direction = []string{"both", "ingress", "egress"}[seed%3]
		res, err := generatePolicy(slog.Default(), flows, nil, nil, opts)
		if err != nil {
			if strings.Contains(err.Error(), "nothing to generate") {
				continue
			}
			t.Fatalf("seed %d: %v", seed, err)
		}
		if !res.SelfCheck.Passed {
			t.Fatalf("seed %d: generated policy drops its own traffic: %v\n%s", seed, res.SelfCheck.NewlyDropped, res.YAML)
		}
	}
}

// A peer that only shows up at the end of the window (a cron job) is what
// a too-short recording misses: the holdout and the saturation count must
// both say so.
func TestGenerateHoldoutFindsLateTraffic(t *testing.T) {
	flows := labScenario()
	flows = append(flows, genFlow(58*time.Minute, epReport, epCheckout, "TCP", 8080))
	res := mustGenerate(t, flows, genOpts(t, "app=checkout"))
	if !res.SelfCheck.Passed {
		t.Fatalf("self-check: %v", res.SelfCheck.NewlyDropped)
	}
	if !res.Holdout.Ran || len(res.Holdout.NewlyDropped) != 1 || !strings.Contains(res.Holdout.NewlyDropped[0], "report") {
		t.Fatalf("holdout should flag the late cron peer: %+v", res.Holdout)
	}
	if res.NewEdgesInTail != 1 {
		t.Fatalf("NewEdgesInTail = %d, want 1", res.NewEdgesInTail)
	}
	// Only churning labels besides its service account: selected by that.
	if !strings.Contains(res.YAML, `"io.cilium.k8s.policy.serviceaccount": "report"`) || strings.Contains(res.YAML, "job-name") {
		t.Fatalf("cron peer should be selected by service account:\n%s", res.YAML)
	}
	if !strings.Contains(res.YAML, "LOW CONFIDENCE") {
		t.Fatalf("a once-seen edge should be marked low confidence:\n%s", res.YAML)
	}
}

func TestGenerateExcludedEdgeIsLeftOut(t *testing.T) {
	opts := genOpts(t, "app=checkout")
	first := mustGenerate(t, labScenario(), opts)
	var worldID string
	for _, e := range first.Edges {
		if e.Peer.Entity == "world" {
			worldID = e.ID
		}
	}
	opts.exclude = map[string]bool{worldID: true}
	res := mustGenerate(t, labScenario(), opts)
	if strings.Contains(res.YAML, `"world"`) {
		t.Fatalf("excluded edge still in the policy:\n%s", res.YAML)
	}
	if !res.SelfCheck.Passed {
		t.Fatalf("excluded traffic is expected to drop and must not fail the self-check: %v", res.SelfCheck.NewlyDropped)
	}
}

func TestGenerateDirectionAndPeerLabelKeys(t *testing.T) {
	opts := genOpts(t, "app=checkout")
	opts.direction = "ingress"
	opts.peerLabelKeys = []string{"io.cilium.k8s.policy.serviceaccount"}
	res := mustGenerate(t, labScenario(), opts)
	if strings.Contains(res.YAML, "egress:") {
		t.Fatalf("--direction ingress emitted egress:\n%s", res.YAML)
	}
	if !strings.Contains(res.YAML, `"io.cilium.k8s.policy.serviceaccount": "frontend"`) || strings.Contains(res.YAML, `"app.kubernetes.io/name": "frontend"`) {
		t.Fatalf("--peer-label-keys should win over the defaults:\n%s", res.YAML)
	}
}

func TestGenerateSetBasedSelector(t *testing.T) {
	res := mustGenerate(t, labScenario(), genOpts(t, "app in (checkout,cart),tier notin (batch)"))
	if !res.SelfCheck.Passed || !strings.Contains(res.YAML, "matchExpressions:") || !strings.Contains(res.YAML, "operator: NotIn") {
		t.Fatalf("set-based selector:\n%s\n%+v", res.YAML, res.SelfCheck)
	}
}

func TestGenerateNothingSelected(t *testing.T) {
	_, err := generatePolicy(slog.Default(), labScenario(), nil, nil, genOpts(t, "app=nope"))
	if err == nil || !strings.Contains(err.Error(), "nothing to generate") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseSubjectSelectorRequiresBoth(t *testing.T) {
	if _, err := parseSubjectSelector("", "app=x"); err == nil {
		t.Error("missing namespace accepted")
	}
	if _, err := parseSubjectSelector("shop", " "); err == nil {
		t.Error("empty selector accepted")
	}
	if _, err := parseSubjectSelector("shop", "app in ("); err == nil {
		t.Error("invalid selector accepted")
	}
	// The UI's autocomplete joins picked terms with ", ".
	s, err := parseSubjectSelector("shop", "app=checkout, tier=web")
	if err != nil || len(s.ls.MatchLabels) != 2 || s.ls.MatchLabels["tier"] != "web" {
		t.Errorf("spaced selector: %+v, %v", s, err)
	}
}

func TestSubjectHubbleWhitelist(t *testing.T) {
	s, _ := parseSubjectSelector("shop", "tier=web,app=checkout")
	wl, err := s.hubbleWhitelist()
	if err != nil || len(wl) != 2 || wl[0].SourceLabel[0] != "k8s:app=checkout,k8s:tier=web" || wl[1].DestinationPod[0] != "shop/" {
		t.Fatalf("whitelist = %v, %v", wl, err)
	}
	s, _ = parseSubjectSelector("shop", "app in (a,b)")
	wl, _ = s.hubbleWhitelist()
	for _, f := range wl {
		if len(f.SourceLabel) > 0 || len(f.DestinationLabel) > 0 {
			t.Fatalf("set-based selector must fall back to the namespace only: %v", wl)
		}
	}
}

func TestPolicyName(t *testing.T) {
	s, _ := parseSubjectSelector("shop", "app.kubernetes.io/name=Checkout")
	if got := policyName(generateOptions{subject: s}); got != "app-kubernetes-io-name-checkout-generated" {
		t.Fatalf("policyName = %q", got)
	}
	if got := policyName(generateOptions{subject: s, name: "mine"}); got != "mine" {
		t.Fatalf("--name ignored: %q", got)
	}
}

// The report is what a CLI user reads to decide whether to trust the
// policy, so its verdict lines are checked on the Generate lab's two real
// captures: a quiet window, and one the nightly audit job ran into at the end.
func TestPrintGenerateReportOnLabCaptures(t *testing.T) {
	gen := func(fixture string) *generateResult {
		t.Helper()
		c, err := readCapture("ui/e2e/fixtures/generate/" + fixture)
		if err != nil {
			t.Fatal(err)
		}
		subject, err := parseSubjectSelector("orders", "app=orders")
		if err != nil {
			t.Fatal(err)
		}
		noLive := func() (api.Rules, []string, error) { return nil, nil, fmt.Errorf("no cluster in tests") }
		res, err := generateFromCapture(slog.Default(), c, c.problems(), noLive, generateOptions{subject: subject, direction: "both"}, false)
		if err != nil || res.Refused != "" {
			t.Fatalf("%s: err=%v refused=%q", fixture, err, res.Refused)
		}
		return res
	}
	report := func(res *generateResult) string {
		var b strings.Builder
		printGenerateReport(&b, res)
		return b.String()
	}

	quiet := report(gen("orders.flows.jsonl.gz"))
	for _, want := range []string{"4 edge(s)", "Self-check passed:", "Holdout passed:", "Saturated: no new edge"} {
		if !strings.Contains(quiet, want) {
			t.Errorf("quiet window report lacks %q:\n%s", want, quiet)
		}
	}

	late := report(gen("orders-audit-in-tail.flows.jsonl.gz"))
	for _, want := range []string{"Self-check passed:", "Holdout found new traffic:", "Not saturated: 1 of"} {
		if !strings.Contains(late, want) {
			t.Errorf("late-traffic report lacks %q:\n%s", want, late)
		}
	}

	failed := report(&generateResult{
		Skipped:   map[string]int{"reply": 2},
		SelfCheck: checkResult{NewlyDropped: []string{"webapp/x -> orders/y TCP:8080"}},
		Holdout:   holdoutResult{Reason: "too few flows"},
		Problems:  []string{"Hubble lost 3 event(s)"},
	})
	for _, want := range []string{"Not used: 2 reply.", "warning: Hubble lost 3 event(s)", "Self-check FAILED: 1 flow(s)", "  webapp/x -> orders/y TCP:8080", "Holdout: not run (too few flows)."} {
		if !strings.Contains(failed, want) {
			t.Errorf("failed report lacks %q:\n%s", want, failed)
		}
	}
}

func TestPrintRecordSummaryNamesWhatMayBeMissing(t *testing.T) {
	var b strings.Builder
	printRecordSummary(&b, "x.flows.jsonl.gz", &captureTrailer{Reason: "duration reached", Quality: captureQuality{
		Flows:            42,
		LostEvents:       map[string]uint64{"HUBBLE_RING_BUFFER": 5},
		UnavailableNodes: []string{"worker-2"},
	}})
	out := b.String()
	for _, want := range []string{"Recorded 42 flows to x.flows.jsonl.gz (duration reached).", "Hubble lost 5 event(s)", "worker-2"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary lacks %q:\n%s", want, out)
		}
	}
}

func TestCaptureStartPrefersHeader(t *testing.T) {
	flow := &flowpb.Flow{Time: timestamppb.New(genT0)}
	if got := captureStart(&capture{header: &captureHeader{Start: genT0.Add(-time.Minute)}, flows: []*flowpb.Flow{flow}}); !got.Equal(genT0.Add(-time.Minute)) {
		t.Errorf("with header: %v", got)
	}
	if got := captureStart(&capture{flows: []*flowpb.Flow{flow}}); !got.Equal(genT0) {
		t.Errorf("header-less: %v", got)
	}
	if got := captureStart(&capture{}); !got.IsZero() {
		t.Errorf("empty: %v", got)
	}
}

// runGenerate end to end on the Generate lab capture, as a user runs it:
// the policy on stdout, the report on stderr. A temporary XDG_CONFIG_HOME
// keeps a developer's own config file out of the test.
func TestRunGenerateFromCaptureFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("NO_COLOR", "1")
	stdout, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = stdout, stderr
	runGenerate([]string{"-n", "orders", "--selector", "app=orders", "--flows-file", "ui/e2e/fixtures/generate/orders.flows.jsonl.gz", "--name", "orders-from-test"})
	os.Stdout, os.Stderr = oldOut, oldErr
	stdout.Close()
	stderr.Close()

	policy, _ := os.ReadFile(stdout.Name())
	report, _ := os.ReadFile(stderr.Name())
	for _, want := range []string{"kind: CiliumNetworkPolicy", `name: "orders-from-test"`, "orders-client"} {
		if !strings.Contains(string(policy), want) {
			t.Errorf("policy lacks %q:\n%s", want, policy)
		}
	}
	if !strings.Contains(string(report), "Self-check passed:") {
		t.Errorf("report lacks the self-check verdict:\n%s", report)
	}
}
