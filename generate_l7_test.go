package main

// toFQDNs and HTTP rules from recorded L7 traffic. The flows are what
// Hubble reports while the workload runs under visibilityPolicy: DNS and
// HTTP request records beside the L4 flows, destination_names on traffic
// outside the cluster. The baseline is that visibility policy, so these
// also prove the self-check judges the generated policy as REPLACING it:
// added on top of an allow-all policy, nothing could ever be dropped.

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/policy/api"
)

func dnsRequest(at time.Duration, src, dst genEP, query string) *flowpb.Flow {
	f := genFlow(at, src, dst, "UDP", 53)
	f.L7 = &flowpb.Layer7{Type: flowpb.L7FlowType_REQUEST, Record: &flowpb.Layer7_Dns{Dns: &flowpb.DNS{Query: query}}}
	return f
}

func httpReqFlow(at time.Duration, src, dst genEP, port uint32, method, url string) *flowpb.Flow {
	f := genFlow(at, src, dst, "TCP", port)
	f.L7 = &flowpb.Layer7{Type: flowpb.L7FlowType_REQUEST, Record: &flowpb.Layer7_Http{Http: &flowpb.HTTP{Method: method, Url: url}}}
	return f
}

func toNamed(at time.Duration, src, dst genEP, port uint32, names ...string) *flowpb.Flow {
	f := genFlow(at, src, dst, "TCP", port)
	f.DestinationNames = names
	return f
}

// visibleScenario is checkout under the visibility policy for an hour:
// HTTP from the frontend on 8080 (one path also with a query), DNS through
// the proxy, an external API by name, and one external IP never looked up.
func visibleScenario() []*flowpb.Flow {
	var flows []*flowpb.Flow
	for i := 0; i < 12; i++ {
		at := time.Duration(i) * 5 * time.Minute
		flows = append(flows,
			genFlow(at, epFrontend, epCheckout, "TCP", 8080),
			httpReqFlow(at+time.Second, epFrontend, epCheckout, 8080, "GET", "http://checkout:8080/orders"),
			httpReqFlow(at+2*time.Second, epFrontend, epCheckout, 8080, "GET", "http://checkout:8080/orders?id=7"),
			httpReqFlow(at+3*time.Second, epFrontend, epCheckout, 8080, "POST", "http://checkout:8080/orders"),
			genFlow(at+4*time.Second, epCheckout, epKubeDNS, "UDP", 53),
			dnsRequest(at+5*time.Second, epCheckout, epKubeDNS, "api.payments.example."),
			toNamed(at+6*time.Second, epCheckout, epWorld, 443, "API.payments.example.", "api.payments.example"),
			genFlow(at+7*time.Second, epCheckout, genEP{id: epWorld.id, labels: epWorld.labels, ip: "198.51.100.9"}, "TCP", 443),
		)
	}
	return flows
}

func visibilityRules(t *testing.T, opts generateOptions, ports ...uint16) api.Rules {
	t.Helper()
	rules, err := parseCandidateYAML(slog.Default(), []byte(visibilityPolicy(opts, ports)), opts.subject.namespace)
	if err != nil {
		t.Fatalf("visibility policy does not parse: %v\n%s", err, visibilityPolicy(opts, ports))
	}
	return rules
}

func TestGenerateFQDNAndHTTPRules(t *testing.T) {
	opts := genOpts(t, "app=checkout")
	res, err := generatePolicy(slog.Default(), visibleScenario(), visibilityRules(t, opts, 8080), nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !res.SelfCheck.Passed {
		t.Fatalf("self-check failed: %v\n%s", res.SelfCheck.NewlyDropped, res.YAML)
	}
	for _, want := range []string{
		`- toFQDNs:
        - matchName: "api.payments.example"`,
		`rules:
            dns:
              - matchPattern: "*"`,
		`- method: "GET"
                path: "/orders(\\?.*)?"`,
		`- method: "POST"
                path: "/orders"`,
		`- toEntities:
        - "world"`,
	} {
		if !strings.Contains(res.YAML, want) {
			t.Errorf("policy lacks\n%s\n---\n%s", want, res.YAML)
		}
	}
	if strings.Count(res.YAML, "matchName") != 1 {
		t.Errorf("names must be folded to one lowercase, dot-less name:\n%s", res.YAML)
	}
	if !strings.Contains(res.YAML, "verdict --replace-existing") {
		t.Errorf("header must tell to judge it as replacing the visibility policy:\n%s", res.YAML)
	}
	for _, e := range res.Edges {
		if e.HTTP == nil {
			t.Errorf("edge %s: HTTP is nil, the UI needs []", e.ID)
		}
	}
}

// The self-check must catch a policy missing what was recorded, even with
// the allow-all visibility policy live: a missing name, a missing path.
func TestSelfCheckJudgesNamesAndPathsAsReplacing(t *testing.T) {
	opts := genOpts(t, "app=checkout")
	baseline := visibilityRules(t, opts, 8080)
	m, err := newSubjectMatcher(slog.Default(), opts.subject)
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	// Without the never-looked-up IP: its toEntities: world rule would
	// allow the named destination too, whatever the toFQDNs rule says.
	var flows []*flowpb.Flow
	for _, f := range visibleScenario() {
		if f.GetIP().GetDestination() != "198.51.100.9" {
			flows = append(flows, f)
		}
	}
	used, _, _, err := classify(m, flows, opts)
	if err != nil {
		t.Fatal(err)
	}
	_, yaml, _, err := buildPolicy(slog.Default(), used, opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, cut, wantDropped string }{
		{"missing name", `- matchName: "api.payments.example"`, `- matchName: "other.example"`},
		{"missing path", `- method: "POST"`, `- method: "PUT"`},
	} {
		broken := strings.Replace(yaml, c.cut, c.wantDropped, 1)
		rules, err := parseCandidateYAML(slog.Default(), []byte(broken), "shop")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		check, err := judgeAgainst(slog.Default(), baseline, nil, rules, used, opts)
		if err != nil {
			t.Fatal(err)
		}
		if check.Passed {
			t.Errorf("%s: self-check passed a policy that drops recorded traffic", c.name)
		}
	}
}

func TestGenerateHTTPOffKeepsPortRules(t *testing.T) {
	opts := genOpts(t, "app=checkout")
	opts.httpOff = "Hubble redacts URL queries on this cluster"
	res, err := generatePolicy(slog.Default(), visibleScenario(), visibilityRules(t, opts, 8080), nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.YAML, "http:") || !res.SelfCheck.Passed {
		t.Fatalf("httpOff: want no HTTP rules and a passing self-check:\n%s", res.YAML)
	}
	if !strings.Contains(strings.Join(res.Notes, "\n"), "no HTTP rules were generated: Hubble redacts") {
		t.Errorf("notes don't say why: %v", res.Notes)
	}
}

func TestGenerateFQDNWithoutDNSIsNoted(t *testing.T) {
	opts := genOpts(t, "app=checkout")
	flows := []*flowpb.Flow{toNamed(0, epCheckout, epWorld, 443, "api.payments.example"), toNamed(time.Minute, epCheckout, epWorld, 443, "api.payments.example")}
	res := mustGenerate(t, flows, opts)
	if !strings.Contains(strings.Join(res.Notes, "\n"), "toFQDNs rules but no DNS rule") {
		t.Errorf("notes = %v", res.Notes)
	}
}

// The visibility policy is only worth applying if Cilium's engine really
// sends port 53 and the HTTP ports through the proxy despite its allow-all
// rules, and allows everything else without one.
func TestVisibilityPolicyRedirectsOnlyDNSAndHTTP(t *testing.T) {
	opts := genOpts(t, "app=checkout")
	const subject, client, dns identity.NumericIdentity = 1000, 1001, 1003
	ids := identity.IdentityMap{
		subject: labels.ParseLabelArray("k8s:app=checkout", "k8s:io.kubernetes.pod.namespace=shop"),
		client:  labels.ParseLabelArray("k8s:app=frontend", "k8s:io.kubernetes.pod.namespace=shop"),
		dns:     labels.ParseLabelArray("k8s:k8s-app=kube-dns", "k8s:io.kubernetes.pod.namespace=kube-system"),
	}
	e, err := newVerdictEngine(slog.Default(), visibilityRules(t, opts, 8080), ids)
	if err != nil {
		t.Fatal(err)
	}
	defer e.close(slog.Default())
	epp, err := e.distillFor(slog.Default(), subject)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name     string
		key      policy.Key
		redirect bool
	}{
		{"DNS over UDP", policy.EgressKey().WithIdentity(dns).WithUDPPort(53), true},
		{"DNS over TCP", policy.EgressKey().WithIdentity(dns).WithTCPPort(53), true},
		{"HTTP in", policy.IngressKey().WithIdentity(client).WithTCPPort(8080), true},
		{"HTTP out", policy.EgressKey().WithIdentity(client).WithTCPPort(8080), true},
		{"other port in", policy.IngressKey().WithIdentity(client).WithTCPPort(9090), false},
		{"world out", policy.EgressKey().WithIdentity(identity.ReservedIdentityWorld).WithTCPPort(443), false},
	} {
		if !isAllowed(epp, c.key) {
			t.Errorf("%s: dropped by the visibility policy", c.name)
			continue
		}
		if _, redirected := redirectFilter(epp, c.key); redirected != c.redirect {
			t.Errorf("%s: redirect = %v, want %v", c.name, redirected, c.redirect)
		}
	}
	if got := visibilityPolicy(opts, nil); strings.Contains(got, "ingress:") || strings.Contains(got, "http:") {
		t.Errorf("without --http-port the visibility policy must leave ingress alone:\n%s", got)
	}
}

func TestParseHTTPPorts(t *testing.T) {
	got, err := parseHTTPPorts([]string{"8080,80", "8080"})
	if err != nil || len(got) != 2 || got[0] != 80 || got[1] != 8080 {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"0", "70000", "http"} {
		if _, err := parseHTTPPorts([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Traffic under an L7 rule shows up as REDIRECTED (to the proxy) at L4.
// It was forwarded, not dropped: it must become a rule, not be listed as
// "dropped today" (seen live on the Lab under the visibility policy).
func TestRedirectedFlowsAreUsed(t *testing.T) {
	opts := genOpts(t, "app=checkout")
	var flows []*flowpb.Flow
	for i := 0; i < 4; i++ {
		f := genFlow(time.Duration(i)*time.Minute, epFrontend, epCheckout, "TCP", 8080)
		f.Verdict = flowpb.Verdict_REDIRECTED
		flows = append(flows, f)
	}
	res := mustGenerate(t, flows, opts)
	if len(res.Dropped) != 0 || len(res.Edges) != 1 || res.Edges[0].Flows != 4 {
		t.Fatalf("dropped=%v edges=%v", res.Dropped, res.Edges)
	}
}
