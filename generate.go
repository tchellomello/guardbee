package main

// "generate" turns recorded traffic into a CiliumNetworkPolicy for one
// workload. Unlike everything else in GuardBee, the policy itself is not
// Cilium's output — Cilium has no generator — so it is never trusted on its
// own: it is parsed with Cilium's own Parse() and judged with Cilium's own
// engine against the very flows it came from before anything is printed
// (the self-check). The self-check proves the translation, not that the
// policy is safe: traffic the recording missed is dropped once the policy
// enforces default deny. The holdout split and the saturation count are the
// evidence about that, shown beside the policy; neither is a guarantee.
//
// Known v1 simplifications (documented, not silent — also in the README):
//   - TCP/UDP by exact destination port. ICMP and other protocols get no
//     rules (counted in the output).
//   - L7 only where Hubble recorded it, i.e. behind Cilium's proxy:
//     destination_names become toFQDNs matchName (exact, one per name),
//     HTTP requests become http rules with the recorded method and the
//     exact escaped path (generate_l7.go). Nothing is generalized. The
//     proxy has to be on that traffic while recording: --visibility-policy
//     prints an allow-all policy that puts it there, for the user to apply.
//     Its name is the generated policy's, so every judgment here uses
//     replace semantics. No HTTP rules when Hubble redacts URL queries or
//     the capture doesn't say (opts.httpOff): path rules match the query.
//   - Outside destinations without a recorded name become toEntities:
//     world plus the port, not per-IP CIDRs: those break as CDN/SaaS IPs
//     rotate, and the self-check could not verify them anyway — Cilium
//     gives an IP cidr: labels only once a policy selects its prefix
//     (ipcache), which the embedded engine does not model, so recorded
//     traffic to reserved:world never matches a new toCIDR rule.
//   - Only FORWARDED (and REDIRECTED, the L4 half of proxied traffic)
//     flows become rules; traffic dropped today (including audit-mode
//     verdicts) is listed, never allowed.
//   - A direction with no observed traffic is left out of the policy
//     entirely (it stays default-allow), rather than emitted as deny-all.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/policy/api"
	"github.com/spf13/pflag"
)

const (
	exitGenerateRefused    = 2 // the self-check found an observed flow the generated policy drops
	exitGenerateIncomplete = 3 // the capture says traffic may be missing; --allow-incomplete accepts it

	// holdoutShare is the tail of the window held out from generation and
	// judged against a policy built from the rest.
	holdoutShare = 0.2
	// lowConfidenceFlows marks an edge seen this few times: one cron run or
	// one retry is weak evidence the traffic is part of the workload.
	lowConfidenceFlows = 3
)

type generateOptions struct {
	subject       *subjectSelector
	direction     string // ingress, egress or both
	peerLabelKeys []string
	name          string
	// exclude lists edge IDs (generatedEdge.ID) to leave out: the UI's
	// unticked rows. Their flows are then expected to be dropped, so the
	// self-check and holdout skip them.
	exclude map[string]bool
	// httpOff says why recorded HTTP requests can't become rules (and
	// aren't judged): Hubble redacting URL queries, or a capture that
	// doesn't say whether it did. "" generates them.
	httpOff string
}

// peer is the other side of an edge, already in the form it takes in the
// policy: endpoint labels or an entity.
type peer struct {
	Kind   string            `json:"kind"` // endpoints, fqdn, entity
	Labels map[string]string `json:"labels,omitempty"`
	Entity string            `json:"entity,omitempty"`
	Name   string            `json:"name,omitempty"` // fqdn: the exact DNS name
}

func (p peer) key() string {
	switch p.Kind {
	case "entity":
		return "entity:" + p.Entity
	case "fqdn":
		return "fqdn:" + p.Name
	}
	keys := make([]string, 0, len(p.Labels))
	for k := range p.Labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+p.Labels[k])
	}
	return "endpoints:" + strings.Join(parts, ",")
}

func (p peer) display() string {
	switch p.Kind {
	case "entity":
		return p.Entity
	case "fqdn":
		return p.Name
	}
	ns := p.Labels[nsLabelKey]
	var parts []string
	for _, kv := range strings.Split(strings.TrimPrefix(p.key(), "endpoints:"), ",") {
		if !strings.HasPrefix(kv, nsLabelKey+"=") {
			parts = append(parts, kv)
		}
	}
	if len(parts) == 0 {
		return ns + "/*"
	}
	return ns + "/" + strings.Join(parts, ",")
}

// generatedEdge is one (direction, peer, protocol, port) the workload was
// seen using, with the evidence for it.
type generatedEdge struct {
	ID        string    `json:"id"`
	Direction string    `json:"direction"`
	Peer      peer      `json:"peer"`
	PeerName  string    `json:"peerName"`
	Protocol  string    `json:"protocol"`
	Port      uint16    `json:"port"`
	Flows     int       `json:"flows"`
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	Excluded  bool      `json:"excluded"`
	// DNS: DNS requests to this peer went through Cilium's DNS proxy; with
	// any toFQDNs rule in the policy, the rule to it keeps a DNS rule so
	// the proxy goes on learning the IPs behind the names.
	DNS bool `json:"dns"`
	// HTTP is every request recorded on this edge, exact; empty when none
	// was (no proxy while recording) or httpOff.
	HTTP []httpPath `json:"http"`
}

func edgeID(dir string, p peer, proto string, port uint16) string {
	return fmt.Sprintf("%s|%s|%s/%d", dir, p.key(), proto, port)
}

type generateResult struct {
	YAML      string          `json:"yaml"`
	Name      string          `json:"name"`
	Edges     []generatedEdge `json:"edges"`
	Dropped   []generatedEdge `json:"droppedToday"` // traffic dropped today: listed, never allowed
	Observed  int             `json:"observedFlows"`
	Skipped   map[string]int  `json:"skipped"`
	From      time.Time       `json:"from"`
	To        time.Time       `json:"to"`
	SelfCheck checkResult     `json:"selfCheck"`
	Holdout   holdoutResult   `json:"holdout"`
	// NewEdgesInTail counts edges first seen in the held-out tail of the
	// window: a window still discovering new traffic at its end is not
	// saturated, whatever the holdout verdict.
	NewEdgesInTail int `json:"newEdgesInTail"`
	// Refused is set when nothing may be handed out: "self-check" or
	// "incomplete" (generateFromCapture).
	Refused string   `json:"refused,omitempty"`
	Notes   []string `json:"notes"`
	// Problems are the capture's own completeness warnings.
	Problems        []string `json:"problems"`
	SkippedBaseline []string `json:"skippedBaseline,omitempty"`
}

type checkResult struct {
	Judged       int      `json:"judged"`
	NewlyDropped []string `json:"newlyDropped"`
	Passed       bool     `json:"passed"`
}

type holdoutResult struct {
	Ran          bool      `json:"ran"`
	Reason       string    `json:"reason,omitempty"` // why it did not run
	Cut          time.Time `json:"cut"`
	TrainFlows   int       `json:"trainFlows"`
	TestFlows    int       `json:"testFlows"`
	NewlyDropped []string  `json:"newlyDropped"`
}

// subjectMatcher decides which flow endpoints the subject selector selects,
// with Cilium's engine: a deny-all CNP carrying the selector, parsed with
// Cilium's own Parse() (which also adds the namespace), and an identity is
// selected exactly when that policy enables ingress enforcement on it — the
// same reading workloads.go's matchWorkloads uses.
type subjectMatcher struct {
	logger *slog.Logger
	engine *verdictEngine
	cache  map[identity.NumericIdentity]bool
}

func newSubjectMatcher(logger *slog.Logger, s *subjectSelector) (*subjectMatcher, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: guardbee-subject\n  namespace: %s\nspec:\n", yamlString(s.namespace))
	writeSelectorYAML(&b, "  endpointSelector", s)
	b.WriteString("  ingress:\n    - {}\n")
	rules, err := parseCandidateYAML(logger, b.Bytes(), s.namespace)
	if err != nil {
		return nil, fmt.Errorf("selector %q: %w", s.raw, err)
	}
	e, err := newVerdictEngine(logger, rules, identity.IdentityMap{})
	if err != nil {
		return nil, err
	}
	return &subjectMatcher{logger: logger, engine: e, cache: map[identity.NumericIdentity]bool{}}, nil
}

func (m *subjectMatcher) selects(ep *flowpb.Endpoint) (bool, error) {
	if ep.GetIdentity() == 0 {
		return false, nil
	}
	nid := engineNID(ep)
	if v, ok := m.cache[nid]; ok {
		return v, nil
	}
	ids := identity.IdentityMap{}
	addEndpointIdentity(ids, ep)
	m.engine.addIdentities(m.logger, ids)
	epp, err := m.engine.distillFor(m.logger, nid)
	if err != nil {
		return false, err
	}
	v := epp.SelectorPolicy.IngressPolicyEnabled
	m.cache[nid] = v
	return v, nil
}

func (m *subjectMatcher) close() { m.engine.close(m.logger) }

// subjectFlow is a flow the subject took part in, on one side.
type subjectFlow struct {
	flow *flowpb.Flow
	dir  string // egress: the subject is the source; ingress: the destination
	peer peer
	ok   bool // peer could be expressed in a policy
	edge string
}

const nsLabelKey = "io.kubernetes.pod.namespace"

// preferredPeerKeys are tried in order for an in-cluster peer: the first
// one the peer carries names it. These are the labels people write
// policies with; the service account comes next as the most stable identity
// a pod has when it carries none of them.
var preferredPeerKeys = []string{"app.kubernetes.io/name", "app", "k8s-app", "name"}

const serviceAccountKey = "io.cilium.k8s.policy.serviceaccount"

// churningLabel reports labels that change on every rollout, job run or
// replica, and labels Cilium adds for its own bookkeeping: selecting on any
// of them makes a rule stop matching on the next deploy.
func churningLabel(k string) bool {
	switch k {
	case "pod-template-hash", "controller-revision-hash", "statefulset.kubernetes.io/pod-name",
		"apps.kubernetes.io/pod-index", "job-name", "controller-uid", "pod-template-generation":
		return true
	}
	return strings.HasPrefix(k, "batch.kubernetes.io/") || strings.HasPrefix(k, "io.cilium.k8s.") ||
		strings.HasPrefix(k, "io.kubernetes.")
}

// peerFor expresses a flow endpoint the way a policy can select it, or
// says why it can't.
func peerFor(ep *flowpb.Endpoint, opts generateOptions) (peer, error) {
	k8s := map[string]string{}
	reserved := map[string]bool{}
	for _, l := range ep.GetLabels() {
		src, kv, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		k, v, _ := strings.Cut(kv, "=")
		switch src {
		case "reserved":
			reserved[k] = true
		case "k8s":
			k8s[k] = v
		}
	}
	// A reserved identity is selected by its entity; kube-apiserver comes
	// first because the apiserver's identity also carries host/remote-node.
	for _, e := range []string{"kube-apiserver", "host", "remote-node", "health", "ingress"} {
		if reserved[e] {
			return peer{Kind: "entity", Entity: e}, nil
		}
	}
	if reserved["world"] || reserved["world-ipv4"] || reserved["world-ipv6"] || (len(k8s) == 0 && hasCIDRLabel(ep)) {
		return peer{Kind: "entity", Entity: "world"}, nil
	}
	ns, ok := k8s[nsLabelKey]
	if !ok {
		return peer{}, fmt.Errorf("identity %d has no namespace or reserved label to select it by", ep.GetIdentity())
	}
	lbls := map[string]string{nsLabelKey: ns}
	keys := opts.peerLabelKeys
	picked := false
	for _, k := range keys {
		if v, ok := k8s[k]; ok {
			lbls[k] = v
			picked = true
		}
	}
	for _, k := range preferredPeerKeys {
		if picked {
			break
		}
		if v, ok := k8s[k]; ok {
			lbls[k] = v
			picked = true
		}
	}
	if !picked {
		if v, ok := k8s[serviceAccountKey]; ok {
			lbls[serviceAccountKey] = v
			picked = true
		}
	}
	if !picked {
		for k, v := range k8s {
			if !churningLabel(k) && !strings.HasPrefix(k, "io.cilium.k8s.namespace.labels.") {
				lbls[k] = v
			}
		}
	}
	return peer{Kind: "endpoints", Labels: lbls}, nil
}

func hasCIDRLabel(ep *flowpb.Endpoint) bool {
	for _, l := range ep.GetLabels() {
		if strings.HasPrefix(l, "cidr:") {
			return true
		}
	}
	return false
}

// classify picks the flows the subject took part in and that a policy has
// to keep allowing: forwarded (or redirected to the proxy), not a reply, TCP/UDP with a real port.
// Everything else is counted in skipped by reason; dropped subject traffic
// is returned apart, to be listed and never allowed.
func classify(m *subjectMatcher, flows []*flowpb.Flow, opts generateOptions) (used, dropped []subjectFlow, skipped map[string]int, err error) {
	skipped = map[string]int{}
	for _, f := range flows {
		if f.GetIsReply().GetValue() || f.GetL7().GetType() == flowpb.L7FlowType_RESPONSE {
			skipped["reply"]++
			continue
		}
		srcSel, err := m.selects(f.GetSource())
		if err != nil {
			return nil, nil, nil, err
		}
		dstSel, err := m.selects(f.GetDestination())
		if err != nil {
			return nil, nil, nil, err
		}
		if !srcSel && !dstSel {
			skipped["not the selected workload"]++
			continue
		}
		proto, port := l4Port(f.GetL4())
		if proto == "" {
			skipped["not TCP/UDP (no rule generated)"]++
			continue
		}
		if port == 0 {
			skipped["no destination port"]++
			continue
		}
		// REDIRECTED is the L4 half of traffic handed to Cilium's proxy
		// (an L7 rule): not dropped, its L7 record carries the outcome.
		forwarded := f.GetVerdict() == flowpb.Verdict_FORWARDED || f.GetVerdict() == flowpb.Verdict_REDIRECTED
		var sides []subjectFlow
		if srcSel && opts.direction != "ingress" {
			// A destination outside the cluster that Hubble has names for
			// is one toFQDNs edge per name: any of them would let Cilium's
			// name manager label the IP, and the workload looked up each.
			if names := flowFQDNs(f); len(names) > 0 {
				for _, n := range names {
					p := peer{Kind: "fqdn", Name: n}
					sides = append(sides, subjectFlow{flow: f, dir: "egress", peer: p, ok: true, edge: edgeID("egress", p, proto, port)})
				}
			} else {
				p, perr := peerFor(f.GetDestination(), opts)
				sides = append(sides, subjectFlow{flow: f, dir: "egress", peer: p, ok: perr == nil, edge: edgeID("egress", p, proto, port)})
			}
		}
		if dstSel && opts.direction != "egress" {
			p, perr := peerFor(f.GetSource(), opts)
			sides = append(sides, subjectFlow{flow: f, dir: "ingress", peer: p, ok: perr == nil, edge: edgeID("ingress", p, proto, port)})
		}
		if len(sides) == 0 {
			skipped["other direction (--direction)"]++
			continue
		}
		for _, s := range sides {
			switch {
			case !forwarded:
				dropped = append(dropped, s)
			case !s.ok:
				skipped["peer has no labels a policy can select"]++
			default:
				used = append(used, s)
			}
		}
	}
	return used, dropped, skipped, nil
}

func l4Port(l4 *flowpb.Layer4) (string, uint16) {
	switch {
	case l4.GetTCP() != nil:
		return "TCP", uint16(l4.GetTCP().GetDestinationPort())
	case l4.GetUDP() != nil:
		return "UDP", uint16(l4.GetUDP().GetDestinationPort())
	}
	return "", 0
}

// aggregate folds subject flows into edges, sorted for stable output.
func aggregate(flows []subjectFlow, exclude map[string]bool, httpOff string) []generatedEdge {
	byID := map[string]*generatedEdge{}
	paths := map[string]map[string]*httpPath{}
	for _, s := range flows {
		t := s.flow.GetTime().AsTime().UTC()
		e, ok := byID[s.edge]
		if !ok {
			proto, port := l4Port(s.flow.GetL4())
			e = &generatedEdge{ID: s.edge, Direction: s.dir, Peer: s.peer, PeerName: s.peer.display(), Protocol: proto, Port: port, FirstSeen: t, LastSeen: t, Excluded: exclude[s.edge], HTTP: []httpPath{}}
			byID[s.edge] = e
			paths[s.edge] = map[string]*httpPath{}
		}
		e.Flows++
		e.DNS = e.DNS || isDNSRequest(s.flow)
		if method, path, query, ok := flowHTTPPath(s.flow); ok && httpOff == "" {
			k := method + " " + path
			h := paths[s.edge][k]
			if h == nil {
				h = &httpPath{Method: method, Path: path}
				paths[s.edge][k] = h
			}
			h.Requests++
			h.Query = h.Query || query
		}
		if t.Before(e.FirstSeen) {
			e.FirstSeen = t
		}
		if t.After(e.LastSeen) {
			e.LastSeen = t
		}
	}
	out := make([]generatedEdge, 0, len(byID))
	for id, e := range byID {
		for _, h := range paths[id] {
			e.HTTP = append(e.HTTP, *h)
		}
		sortHTTPPaths(e.HTTP)
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return edgeLess(out[i], out[j]) })
	return out
}

var peerKindOrder = map[string]int{"endpoints": 0, "fqdn": 1, "entity": 2}

func edgeLess(a, b generatedEdge) bool {
	if a.Direction != b.Direction {
		return a.Direction == "ingress"
	}
	if a.Peer.Kind != b.Peer.Kind {
		return peerKindOrder[a.Peer.Kind] < peerKindOrder[b.Peer.Kind]
	}
	if ak, bk := a.Peer.key(), b.Peer.key(); ak != bk {
		return ak < bk
	}
	if a.Protocol != b.Protocol {
		return a.Protocol < b.Protocol
	}
	return a.Port < b.Port
}

// policyName derives a DNS-1123 name from the selector when --name isn't
// given: "app=checkout" -> "app-checkout-generated".
func policyName(opts generateOptions) string {
	if opts.name != "" {
		return opts.name
	}
	n := strings.ToLower(opts.subject.raw)
	n = regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(n, "-")
	n = strings.Trim(n, "-")
	if len(n) > 53 {
		n = strings.Trim(n[:53], "-")
	}
	if n == "" {
		n = "workload"
	}
	return n + "-generated"
}

// yamlString quotes a scalar. JSON strings are valid YAML double-quoted
// scalars, so values that look like numbers, booleans or "null" stay strings.
func yamlString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func writeSelectorYAML(b *bytes.Buffer, field string, s *subjectSelector) {
	b.WriteString(field + ":\n")
	indent := strings.Repeat(" ", len(field)-len(strings.TrimLeft(field, " "))+2)
	if len(s.ls.MatchLabels) > 0 {
		b.WriteString(indent + "matchLabels:\n")
		keys := make([]string, 0, len(s.ls.MatchLabels))
		for k := range s.ls.MatchLabels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(b, "%s  %s: %s\n", indent, yamlString(k), yamlString(s.ls.MatchLabels[k]))
		}
	}
	if len(s.ls.MatchExpressions) > 0 {
		b.WriteString(indent + "matchExpressions:\n")
		for _, e := range s.ls.MatchExpressions {
			fmt.Fprintf(b, "%s  - key: %s\n%s    operator: %s\n", indent, yamlString(e.Key), indent, e.Operator)
			if len(e.Values) > 0 {
				fmt.Fprintf(b, "%s    values:\n", indent)
				for _, v := range e.Values {
					fmt.Fprintf(b, "%s      - %s\n", indent, yamlString(v))
				}
			}
		}
	}
}

// renderPolicy writes the CNP for the included edges: one rule per peer,
// its ports listed together, an evidence comment above each.
func renderPolicy(opts generateOptions, name string, edges []generatedEdge, header []string) string {
	var b bytes.Buffer
	for _, h := range header {
		b.WriteString("# " + h + "\n")
	}
	fmt.Fprintf(&b, "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: %s\n  namespace: %s\nspec:\n", yamlString(name), yamlString(opts.subject.namespace))
	writeSelectorYAML(&b, "  endpointSelector", opts.subject)
	hasFQDN := slices.ContainsFunc(edges, func(e generatedEdge) bool { return e.Peer.Kind == "fqdn" && !e.Excluded })
	for _, dir := range []string{"ingress", "egress"} {
		var groups [][]generatedEdge
		for _, e := range edges {
			if e.Excluded || e.Direction != dir {
				continue
			}
			if n := len(groups); n > 0 && groups[n-1][0].Peer.key() == e.Peer.key() {
				groups[n-1] = append(groups[n-1], e)
			} else {
				groups = append(groups, []generatedEdge{e})
			}
		}
		if len(groups) == 0 {
			continue
		}
		fmt.Fprintf(&b, "  %s:\n", dir)
		for _, g := range groups {
			writeRuleYAML(&b, dir, g, dir == "egress" && hasFQDN)
		}
	}
	return b.String()
}

// writeRuleYAML writes one peer's rule. dnsRules adds a DNS rule (any name)
// to the ports DNS requests were recorded on: a toFQDNs rule only works
// while the workload's DNS goes through Cilium's DNS proxy.
func writeRuleYAML(b *bytes.Buffer, dir string, g []generatedEdge, dnsRules bool) {
	var evidence []string
	low := false
	for _, e := range g {
		evidence = append(evidence, fmt.Sprintf("%s/%d: %d flow(s), %s – %s", e.Protocol, e.Port, e.Flows, e.FirstSeen.Format(time.RFC3339), e.LastSeen.Format(time.RFC3339)))
		low = low || e.Flows < lowConfidenceFlows
	}
	if low {
		b.WriteString("    # LOW CONFIDENCE: seen fewer than " + strconv.Itoa(lowConfidenceFlows) + " times; confirm this traffic is expected.\n")
	}
	for _, line := range evidence {
		b.WriteString("    # " + line + "\n")
	}
	p := g[0].Peer
	from := map[string]string{"ingress": "from", "egress": "to"}[dir]
	switch p.Kind {
	case "endpoints":
		fmt.Fprintf(b, "    - %sEndpoints:\n        - matchLabels:\n", from)
		keys := make([]string, 0, len(p.Labels))
		for k := range p.Labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(b, "            %s: %s\n", yamlString(k), yamlString(p.Labels[k]))
		}
	case "fqdn":
		fmt.Fprintf(b, "    - toFQDNs:\n        - matchName: %s\n", yamlString(p.Name))
	case "entity":
		if p.Entity == "world" && dir == "egress" {
			b.WriteString("    # Any destination outside the cluster on these ports, recorded without a DNS name: narrow it (toFQDNs/toCIDR) by hand before merging.\n")
		}
		fmt.Fprintf(b, "    - %sEntities:\n        - %s\n", from, yamlString(p.Entity))
	}
	// Ports with L7 rules get a toPorts entry each; the rest share one.
	b.WriteString("      toPorts:\n")
	var plain []generatedEdge
	for _, e := range g {
		switch {
		case dnsRules && e.DNS:
			writePortYAML(b, []generatedEdge{e})
			b.WriteString("          rules:\n            dns:\n              - matchPattern: \"*\"\n")
		case len(e.HTTP) > 0:
			writePortYAML(b, []generatedEdge{e})
			b.WriteString("          rules:\n            http:\n")
			for _, h := range e.HTTP {
				fmt.Fprintf(b, "              # %d request(s)\n              - method: %s\n                path: %s\n", h.Requests, yamlString(h.Method), yamlString(h.pathRegex()))
			}
		default:
			plain = append(plain, e)
		}
	}
	if len(plain) > 0 {
		writePortYAML(b, plain)
	}
}

func writePortYAML(b *bytes.Buffer, g []generatedEdge) {
	b.WriteString("        - ports:\n")
	for _, e := range g {
		fmt.Fprintf(b, "            - port: %s\n              protocol: %s\n", yamlString(strconv.Itoa(int(e.Port))), e.Protocol)
	}
}

// buildPolicy aggregates flows into edges and renders and parses the
// policy. The parse is Cilium's own: a policy it rejects is a generator bug.
func buildPolicy(logger *slog.Logger, used []subjectFlow, opts generateOptions, header []string) ([]generatedEdge, string, api.Rules, error) {
	edges := aggregate(used, opts.exclude, opts.httpOff)
	yaml := renderPolicy(opts, policyName(opts), edges, header)
	rules, err := parseCandidateYAML(logger, []byte(yaml), opts.subject.namespace)
	if err != nil {
		return nil, "", nil, fmt.Errorf("generated policy does not parse (a GuardBee bug): %w\n%s", err, yaml)
	}
	return edges, yaml, rules, nil
}

// judgeAgainst judges the subject flows (once each, excluded edges left
// out) with baseline+candidate, returning what would newly drop.
//
// The candidate REPLACES any baseline policy of the same name, as applying
// the generated file does: above all the visibility policy it was recorded
// under, which allows everything and would make every flow pass.
func judgeAgainst(logger *slog.Logger, baselineRules api.Rules, skipped []string, candidate api.Rules, flows []subjectFlow, opts generateOptions) (checkResult, error) {
	_, _, _, base, cand, err := buildVerdictEnginesFromRules(logger, baselineRules, skipped, candidate, true)
	if err != nil {
		return checkResult{}, err
	}
	if opts.httpOff != "" {
		reason := opts.httpOff
		cand.httpGate = func() string { return reason }
	}
	defer base.close(logger)
	defer cand.close(logger)
	seen := map[*flowpb.Flow]bool{}
	var batch []*flowpb.Flow
	for _, s := range flows {
		if opts.exclude[s.edge] || seen[s.flow] {
			continue
		}
		seen[s.flow] = true
		batch = append(batch, s.flow)
	}
	comp := judgeFetchedFlows(logger, base, cand, batch, opts.subject.namespace, flowFilter{}, uint64(len(batch)), false)
	res := checkResult{Judged: len(batch) - comp.counts.notSimulated}
	for i, r := range comp.rows {
		if r.change == "NEWLY_DROPPED" {
			req := ""
			if r.l7Request != "" {
				req = " " + r.l7Request
			}
			res.NewlyDropped = append(res.NewlyDropped, fmt.Sprintf("%s -> %s %s:%d%s (%dx)", r.src, r.dstDisplay(), r.proto, r.port, req, comp.rowCounts[i]))
		}
	}
	res.Passed = len(res.NewlyDropped) == 0
	return res, nil
}

// generatePolicy is the whole pipeline over already-loaded flows, shared by
// the CLI and the UI so both produce the same policy for the same input.
func generatePolicy(logger *slog.Logger, flows []*flowpb.Flow, baselineRules api.Rules, skippedBaseline []string, opts generateOptions) (*generateResult, error) {
	if opts.exclude == nil {
		opts.exclude = map[string]bool{}
	}
	m, err := newSubjectMatcher(logger, opts.subject)
	if err != nil {
		return nil, err
	}
	defer m.close()
	used, dropped, skipped, err := classify(m, flows, opts)
	if err != nil {
		return nil, err
	}
	res := &generateResult{Name: policyName(opts), Observed: len(used), Skipped: skipped, SkippedBaseline: skippedBaseline, Notes: []string{}}
	if len(used) == 0 {
		return nil, fmt.Errorf("no forwarded TCP/UDP traffic of %q in %s in this capture: nothing to generate from", opts.subject.raw, opts.subject.namespace)
	}
	res.From, res.To = used[0].flow.GetTime().AsTime().UTC(), used[0].flow.GetTime().AsTime().UTC()
	for _, s := range used {
		t := s.flow.GetTime().AsTime().UTC()
		if t.Before(res.From) {
			res.From = t
		}
		if t.After(res.To) {
			res.To = t
		}
	}

	header := []string{
		fmt.Sprintf("Generated by %s generate from %d observed flow(s) of %q in %s, %s – %s.", binName, len(used), opts.subject.raw, opts.subject.namespace, res.From.Format(time.RFC3339), res.To.Format(time.RFC3339)),
		"Only traffic seen in that window is allowed: anything it missed (cron jobs, failover, renewals) will be dropped.",
		"Before merging, re-run: " + binName + " verdict --replace-existing -n " + opts.subject.namespace + " <this file>  (against fresh live traffic).",
	}
	edges, yaml, rules, err := buildPolicy(logger, used, opts, header)
	if err != nil {
		return nil, err
	}
	res.Edges, res.YAML = edges, yaml
	for _, d := range aggregate(dropped, nil, opts.httpOff) {
		res.Dropped = append(res.Dropped, d)
	}
	for _, dir := range []string{"ingress", "egress"} {
		if opts.direction != "both" && opts.direction != dir {
			continue
		}
		if !slices.ContainsFunc(edges, func(e generatedEdge) bool { return e.Direction == dir && !e.Excluded }) {
			res.Notes = append(res.Notes, fmt.Sprintf("no %s traffic kept: the policy has no %s section, so %s stays as it is today", dir, dir, dir))
		}
	}
	hasFQDN := slices.ContainsFunc(edges, func(e generatedEdge) bool { return e.Peer.Kind == "fqdn" && !e.Excluded })
	if hasFQDN && !slices.ContainsFunc(edges, func(e generatedEdge) bool { return e.DNS && !e.Excluded && e.Direction == "egress" }) {
		res.Notes = append(res.Notes, "the policy has toFQDNs rules but no DNS rule: no DNS request of the workload was recorded (or its edge is excluded), and toFQDNs only works while DNS goes through Cilium's DNS proxy")
	}
	if opts.httpOff != "" && slices.ContainsFunc(used, func(s subjectFlow) bool { _, _, _, ok := flowHTTPPath(s.flow); return ok }) {
		res.Notes = append(res.Notes, "HTTP requests were recorded, but no HTTP rules were generated: "+opts.httpOff)
	}
	if n := skipped["not TCP/UDP (no rule generated)"]; n > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("%d non-TCP/UDP flow(s) (e.g. ICMP) got no rule; under default deny they will be dropped", n))
	}

	if res.SelfCheck, err = judgeAgainst(logger, baselineRules, skippedBaseline, rules, used, opts); err != nil {
		return nil, err
	}
	res.Holdout, res.NewEdgesInTail, err = holdout(logger, used, edges, baselineRules, skippedBaseline, opts, res.From, res.To)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// holdout builds a policy from the first (1-holdoutShare) of the window and
// judges the rest against it. Edges first seen in the tail are counted
// either way (the saturation signal).
func holdout(logger *slog.Logger, used []subjectFlow, edges []generatedEdge, baselineRules api.Rules, skipped []string, opts generateOptions, from, to time.Time) (holdoutResult, int, error) {
	cut := from.Add(time.Duration(float64(to.Sub(from)) * (1 - holdoutShare)))
	res := holdoutResult{Cut: cut}
	var train, test []subjectFlow
	for _, s := range used {
		if s.flow.GetTime().AsTime().Before(cut) {
			train = append(train, s)
		} else {
			test = append(test, s)
		}
	}
	trainEdges := map[string]bool{}
	for _, s := range train {
		trainEdges[s.edge] = true
	}
	newInTail := 0
	for _, e := range edges {
		if !e.Excluded && !trainEdges[e.ID] {
			newInTail++
		}
	}
	res.TrainFlows, res.TestFlows = len(train), len(test)
	if len(train) == 0 || len(test) == 0 {
		res.Reason = "window too short or too sparse to split"
		return res, newInTail, nil
	}
	_, _, rules, err := buildPolicy(logger, train, opts, nil)
	if err != nil {
		return res, newInTail, err
	}
	check, err := judgeAgainst(logger, baselineRules, skipped, rules, test, opts)
	if err != nil {
		return res, newInTail, err
	}
	res.Ran, res.NewlyDropped = true, check.NewlyDropped
	return res, newInTail, nil
}

func runGenerate(args []string) {
	fs := pflag.NewFlagSet("generate", pflag.ExitOnError)
	flags := registerCommonFlags(fs)
	registerHubbleAddrFlag(fs)
	var selector, direction, name, recordTo, format string
	var flowsFiles, peerKeys []string
	var duration time.Duration
	var allowIncomplete, visibility bool
	var httpPortsRaw []string
	fs.StringVar(&selector, "selector", "", `label selector of the workload to generate a policy for, as kubectl -l takes it (e.g. "app=checkout")`)
	fs.StringArrayVar(&flowsFiles, "flows-file", nil, "capture file(s) from "+binName+" record (or hubble observe -o jsonpb output). Repeatable")
	fs.DurationVar(&duration, "duration", 0, "instead of --flows-file: record live for this long, then generate")
	fs.StringVar(&recordTo, "record-to", "", "with --duration: capture file to write (default: <namespace>-<time>.flows.jsonl.gz)")
	fs.StringVar(&direction, "direction", "both", "which side to generate: ingress, egress or both")
	fs.StringSliceVar(&peerKeys, "peer-label-keys", nil, "label keys to select in-cluster peers by, tried before the defaults (app.kubernetes.io/name, app, k8s-app, name, then the service account)")
	fs.StringVar(&name, "name", "", "metadata.name of the generated policy (default: derived from --selector)")
	fs.BoolVar(&allowIncomplete, "allow-incomplete", false, "generate even when the capture says traffic may be missing (lost events, unavailable nodes, gaps)")
	fs.StringVar(&format, "format", "yaml", "output: yaml (the policy on stdout, report on stderr) or json (everything on stdout)")
	fs.BoolVar(&visibility, "visibility-policy", false, "print the policy to record under instead: allows everything, and sends DNS (and --http-port) through Cilium's proxy so Hubble records the names and paths toFQDNs and HTTP rules are generated from. Same name as the generated policy")
	fs.StringSliceVar(&httpPortsRaw, "http-port", nil, "with --visibility-policy: TCP port(s) whose HTTP requests to record, in both directions. Repeatable")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: %[1]s generate -n <namespace> --selector <labels> (--flows-file <capture>... | --duration D) [flags]

Generates a CiliumNetworkPolicy for one workload from its recorded traffic:
every TCP/UDP peer and port it was seen using, in either direction. The
policy goes to stdout; the report to stderr.

Nothing is printed unless the policy passes a self-check: Cilium's own engine
judges every recorded flow against it, and any it would drop means the
generator got it wrong (exit %[2]d). The self-check does NOT mean the policy
is safe: traffic the recording missed will be dropped. The report shows the
evidence about that — a holdout (a policy from the first 80%% of the window,
judged on the last 20%%) and how many peers were still first seen at the
end of the window — and the policy file says which rules rest on very few
flows. Judge it again against fresh traffic before merging:
  %[1]s verdict -n <namespace> <generated.yaml>

A capture that says traffic may be missing (Hubble lost events, unavailable
nodes, reconnect gaps) is refused (exit %[3]d) unless --allow-incomplete.

DNS names and HTTP paths: Hubble only records them for traffic Cilium's
proxy handles. Record under the policy --visibility-policy prints (apply it,
record, generate), and destinations outside the cluster become toFQDNs
rules by exact name, HTTP requests rules.http by method and exact path.
Without it, they stay toEntities: world and port-only rules.

Flags:
`, binName, exitGenerateRefused, exitGenerateIncomplete)
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n  %[1]s generate -n shop --selector app=checkout --flows-file checkout.flows.jsonl.gz > checkout-cnp.yaml\n  %[1]s generate -n shop --selector app=checkout --duration 10m > checkout-cnp.yaml\n  %[1]s generate -n shop --selector app=checkout --direction ingress --flows-file checkout.flows.jsonl.gz\n  %[1]s generate -n shop --selector app=checkout --visibility-policy --http-port 8080 > visibility.yaml\n", binName)
	}
	_ = fs.Parse(args)
	mustApplyConfig(fs)
	checkHubbleAddr("generate")
	fail := func(code int, err error) {
		fmt.Fprintf(os.Stderr, "%s generate: %v\n", binName, err)
		os.Exit(code)
	}
	namespace := flags.resolveNamespace()
	subject, err := parseSubjectSelector(namespace, selector)
	if err != nil {
		fail(1, err)
	}
	opts := generateOptions{subject: subject, direction: direction, peerLabelKeys: peerKeys, name: name}
	if err := opts.validate(format); err != nil {
		fail(1, err)
	}
	httpPorts, err := parseHTTPPorts(httpPortsRaw)
	if err != nil {
		fail(1, err)
	}
	if visibility {
		fmt.Print(visibilityPolicy(opts, httpPorts))
		return
	}
	if len(httpPorts) > 0 {
		fail(1, errors.New("--http-port only goes with --visibility-policy"))
	}
	if (len(flowsFiles) > 0) == (duration > 0) {
		fail(1, errors.New("pass either --flows-file or --duration"))
	}

	logger := slog.Default()
	if duration > 0 {
		core, cilium, cfg, err := newClientsets(flags.kubeconfig)
		if err != nil {
			fail(1, fmt.Errorf("building clients: %v", err))
		}
		warnOnVersionSkew(core, cfg)
		if recordTo == "" {
			recordTo = fmt.Sprintf("%s-%s.flows.jsonl.gz", namespace, time.Now().UTC().Format("20060102T150405Z"))
		}
		ctx, cancel := recordContext(duration, time.Time{})
		fmt.Fprintf(os.Stderr, "Recording %s in %s for %s to %s — Ctrl+C stops early and generates from what was recorded.\n", selector, namespace, duration, recordTo)
		trailer, err := recordCapture(ctx, logger, core, cilium, cfg, recordTo, subject, time.Time{}, progressPrinter())
		cancel()
		if err != nil {
			fail(1, err)
		}
		printRecordSummary(os.Stderr, recordTo, trailer)
		flowsFiles = []string{recordTo}
	}

	c, problems, err := readCaptures(flowsFiles)
	if err != nil {
		fail(1, err)
	}
	liveBaseline := func() (api.Rules, []string, error) {
		_, cilium, _, err := newClientsets(flags.kubeconfig)
		if err != nil {
			return nil, nil, fmt.Errorf("building clients: %v", err)
		}
		return fetchBaselineRules(logger, cilium, namespace)
	}
	res, err := generateFromCapture(logger, c, problems, liveBaseline, opts, allowIncomplete)
	if err != nil {
		fail(1, err)
	}
	code := map[string]int{"": 0, refusedSelfCheck: exitGenerateRefused, refusedIncomplete: exitGenerateIncomplete}[res.Refused]
	if format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fail(1, err)
		}
		os.Exit(code)
	}
	if res.Refused == refusedIncomplete {
		for _, p := range res.Problems {
			fmt.Fprintln(os.Stderr, colorize(ansiYellow, "warning: "+p))
		}
		fail(code, errors.New("the capture may be missing traffic, so the generated policy could drop it unseen; record again, or pass --allow-incomplete to accept that"))
	}
	printGenerateReport(os.Stderr, res)
	if code == 0 {
		fmt.Print(res.YAML)
		return
	}
	fmt.Fprintln(os.Stderr, colorize(ansiBold+ansiRed, "\nRefused: the generated policy drops traffic it was generated from. This is a GuardBee bug; please report it with the flows above."))
	os.Exit(code)
}

const (
	refusedSelfCheck  = "self-check"
	refusedIncomplete = "incomplete"
)

// generateFromCapture is everything between a loaded capture and a policy
// the caller may hand out, shared by the CLI and the UI so both refuse the
// same captures and the same policies. liveBaseline is only called for a
// capture without its own policy snapshot. A refused result carries
// Refused and never a YAML: a policy that fails its own self-check, or one
// built from a capture that says traffic is missing (unless
// allowIncomplete), is not handed out in any output format.
func generateFromCapture(logger *slog.Logger, c *capture, problems []string, liveBaseline func() (api.Rules, []string, error), opts generateOptions, allowIncomplete bool) (*generateResult, error) {
	if c.header != nil && c.header.Namespace != "" && c.header.Namespace != opts.subject.namespace {
		return nil, fmt.Errorf("capture was recorded in namespace %s, not %s", c.header.Namespace, opts.subject.namespace)
	}
	if problems == nil {
		problems = []string{}
	}
	incomplete := slices.ContainsFunc(problems, func(p string) bool { return !strings.Contains(p, "completeness is unknown") })
	if incomplete && !allowIncomplete {
		return &generateResult{Refused: refusedIncomplete, Problems: problems, Notes: []string{}, Skipped: map[string]int{}, Edges: []generatedEdge{}, Dropped: []generatedEdge{}}, nil
	}
	opts.httpOff = c.httpOff()
	baselineRules, skippedBaseline, fromLive, err := captureBaseline(logger, c, opts.subject.namespace, liveBaseline)
	if err != nil {
		return nil, err
	}
	res, err := generatePolicy(logger, c.flows, baselineRules, skippedBaseline, opts)
	if err != nil {
		return nil, err
	}
	res.Problems = problems
	if fromLive {
		res.Notes = append(res.Notes, "the capture has no policy snapshot, so it was judged against today's live policies")
	}
	if !res.SelfCheck.Passed {
		res.Refused, res.YAML = refusedSelfCheck, ""
	}
	// JSON consumers (--format json, the UI) get [] rather than null for
	// an empty list.
	for _, l := range []*[]string{&res.SelfCheck.NewlyDropped, &res.Holdout.NewlyDropped, &res.Notes} {
		if *l == nil {
			*l = []string{}
		}
	}
	for _, l := range []*[]generatedEdge{&res.Edges, &res.Dropped} {
		if *l == nil {
			*l = []generatedEdge{}
		}
	}
	return res, nil
}

func (o generateOptions) validate(format string) error {
	switch o.direction {
	case "ingress", "egress", "both":
	default:
		return fmt.Errorf("--direction must be ingress, egress or both, got %q", o.direction)
	}
	if format != "yaml" && format != "json" {
		return fmt.Errorf("--format must be yaml or json, got %q", format)
	}
	return nil
}

// captureBaseline returns the policies a capture's traffic ran under: its
// own snapshot, or — for a header-less file — what liveBaseline returns
// (today's live policies, which needs cluster access); fromLive says which.
func captureBaseline(logger *slog.Logger, c *capture, namespace string, liveBaseline func() (api.Rules, []string, error)) (rules api.Rules, skipped []string, fromLive bool, err error) {
	if c.header != nil && c.header.Baseline != nil {
		rules, skipped, err = c.header.Baseline.parse(logger, namespace)
		return rules, skipped, false, err
	}
	rules, skipped, err = liveBaseline()
	if err != nil {
		return nil, nil, true, fmt.Errorf("capture has no policy snapshot, and today's live policies are unavailable: %w", err)
	}
	return rules, skipped, true, nil
}

func printGenerateReport(w io.Writer, res *generateResult) {
	fmt.Fprintf(w, "%d observed flow(s) of the workload, %s – %s; %d edge(s).\n", res.Observed, res.From.Format(time.RFC3339), res.To.Format(time.RFC3339), len(res.Edges))
	var reasons []string
	for k, v := range res.Skipped {
		reasons = append(reasons, fmt.Sprintf("%d %s", v, k))
	}
	sort.Strings(reasons)
	if len(reasons) > 0 {
		fmt.Fprintf(w, "Not used: %s.\n", strings.Join(reasons, ", "))
	}
	for _, p := range res.Problems {
		fmt.Fprintln(w, colorize(ansiYellow, "warning: "+p))
	}
	for _, s := range res.SkippedBaseline {
		fmt.Fprintln(w, colorize(ansiYellow, "warning: baseline policy skipped (uses fromNodes/toNodes, not simulated): "+s))
	}
	for _, d := range res.Dropped {
		fmt.Fprintf(w, "Dropped today, not allowed: %s %s %s/%d (%d flow(s))\n", d.Direction, d.PeerName, d.Protocol, d.Port, d.Flows)
	}
	for _, n := range res.Notes {
		fmt.Fprintln(w, "Note: "+n)
	}

	fmt.Fprintln(w)
	if res.SelfCheck.Passed {
		fmt.Fprintf(w, "%s every one of %d judged flow(s) stays allowed (Cilium's engine, baseline + generated policy).\n", colorize(ansiGreen, "Self-check passed:"), res.SelfCheck.Judged)
	} else {
		fmt.Fprintf(w, "%s %d flow(s) would be dropped by the policy built from them:\n", colorize(ansiRed, "Self-check FAILED:"), len(res.SelfCheck.NewlyDropped))
		for _, r := range res.SelfCheck.NewlyDropped {
			fmt.Fprintln(w, "  "+r)
		}
	}
	h := res.Holdout
	switch {
	case !h.Ran:
		fmt.Fprintf(w, "Holdout: not run (%s).\n", h.Reason)
	case len(h.NewlyDropped) == 0:
		fmt.Fprintf(w, "%s a policy from the traffic before %s allows all %d flow(s) after it.\n", colorize(ansiGreen, "Holdout passed:"), h.Cut.Format(time.RFC3339), h.TestFlows)
	default:
		fmt.Fprintf(w, "%s a policy from the traffic before %s drops %d kind(s) of flow seen after it — the window is likely too short:\n", colorize(ansiYellow, "Holdout found new traffic:"), h.Cut.Format(time.RFC3339), len(h.NewlyDropped))
		for _, r := range h.NewlyDropped {
			fmt.Fprintln(w, "  "+r)
		}
	}
	if res.NewEdgesInTail > 0 {
		fmt.Fprintln(w, colorize(ansiYellow, fmt.Sprintf("Not saturated: %d of %d edge(s) were first seen in the last %d%% of the window; record longer.", res.NewEdgesInTail, len(res.Edges), int(holdoutShare*100))))
	} else {
		fmt.Fprintf(w, "Saturated: no new edge appeared in the last %d%% of the window.\n", int(holdoutShare*100))
	}
	fmt.Fprintln(w)
}
