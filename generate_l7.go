package main

// The L7 half of "generate": DNS names become toFQDNs and recorded HTTP
// requests become rules.http, both exact, never generalized. Hubble only
// records names and requests for traffic Cilium's proxy already handles,
// and since the proxy-visibility annotation is gone that means traffic an
// L7 policy covers: visibilityPolicy prints an allow-all one to record
// under. It carries the generated policy's name, so the self-check (and
// "verdict --replace-existing") judge the generated policy as REPLACING it,
// exactly what "kubectl apply" of the generated file then does. Judged
// against it added on top instead, every flow would pass trivially: the
// visibility policy allows everything.

import (
	"bytes"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	flowpb "github.com/cilium/cilium/api/v1/flow"
)

// httpPath is one method+path the workload served or called on an edge.
// Query says a request carried a query string: Cilium's path rule matches
// the request target with its query (Envoy's :path), so the rule then
// allows any query on that exact path.
type httpPath struct {
	Method   string `json:"method"`
	Path     string `json:"path"`
	Query    bool   `json:"query"`
	Requests int    `json:"requests"`
}

// pathRegex is the rule's path: the exact path, plus any query when one was
// seen. Envoy matches it against the whole :path.
func (h httpPath) pathRegex() string {
	re := regexp.QuoteMeta(h.Path)
	if h.Query {
		re += `(\?.*)?`
	}
	return re
}

// flowFQDNs is the lowercase names, trailing dot removed, Hubble attached to
// a flow whose destination a toFQDNs rule can select (world or CIDR); nil
// for any other destination, or when the source's DNS did not go through
// Cilium's DNS proxy, which is the only way Hubble learns names.
func flowFQDNs(f *flowpb.Flow) []string {
	if !fqdnCandidate(f.GetDestination()) {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, n := range f.GetDestinationNames() {
		n = strings.TrimSuffix(strings.ToLower(n), ".")
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// flowHTTPPath is the method and path of an HTTP request record, query
// split off; ok is false for anything else.
func flowHTTPPath(f *flowpb.Flow) (method, path string, query, ok bool) {
	h := f.GetL7().GetHttp()
	if h == nil || f.GetL7().GetType() != flowpb.L7FlowType_REQUEST {
		return "", "", false, false
	}
	u, err := url.Parse(h.GetUrl())
	if err != nil || h.GetMethod() == "" {
		return "", "", false, false
	}
	// The same target httpRequestFromHubble judges, so a generated rule
	// matches exactly what the self-check feeds it.
	path = u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return h.GetMethod(), path, u.RawQuery != "" || u.ForceQuery, true
}

func isDNSRequest(f *flowpb.Flow) bool {
	return f.GetL7().GetDns() != nil && f.GetL7().GetType() == flowpb.L7FlowType_REQUEST
}

func sortHTTPPaths(p []httpPath) {
	sort.Slice(p, func(i, j int) bool {
		if p[i].Path != p[j].Path {
			return p[i].Path < p[j].Path
		}
		return p[i].Method < p[j].Method
	})
}

// visibilityPolicy is the policy to record under so Hubble sees DNS names
// (and, for httpPorts, HTTP requests): it allows everything in both
// directions — the L3/L4 allow-all rules keep enforcement from dropping
// anything — and adds L7 rules that only send DNS on port 53, and HTTP on
// httpPorts, through Cilium's proxy, matching every query and request.
// Ingress is only touched when there are HTTP ports to see.
func visibilityPolicy(opts generateOptions, httpPorts []uint16) string {
	var b bytes.Buffer
	ports := make([]string, 0, len(httpPorts))
	for _, p := range httpPorts {
		ports = append(ports, strconv.Itoa(int(p)))
	}
	fmt.Fprintf(&b, "# Visibility policy for recording %q in %s with %s record/generate.\n", opts.subject.raw, opts.subject.namespace, binName)
	b.WriteString("# It allows everything, and sends DNS (port 53)")
	if len(ports) > 0 {
		fmt.Fprintf(&b, " and HTTP (TCP %s)", strings.Join(ports, ", "))
	}
	b.WriteString(" through Cilium's proxy so Hubble records names")
	if len(ports) > 0 {
		b.WriteString(" and paths")
	}
	b.WriteString(".\n")
	fmt.Fprintf(&b, "# Check it first: %s verdict -n %s <this file>  (expect 0 NEWLY_DROPPED;\n", binName, opts.subject.namespace)
	b.WriteString("# NEWLY_ALLOWED rows mean live policies restrict this workload today, and it lifts that while applied).\n")
	b.WriteString("# The generated policy has the same name: applying it replaces this one.\n")
	fmt.Fprintf(&b, "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata:\n  name: %s\n  namespace: %s\nspec:\n", yamlString(policyName(opts)), yamlString(opts.subject.namespace))
	writeSelectorYAML(&b, "  endpointSelector", opts.subject)
	writeHTTP := func(entities string) {
		fmt.Fprintf(&b, "    - %s:\n        - \"all\"\n      toPorts:\n        - ports:\n", entities)
		for _, p := range ports {
			fmt.Fprintf(&b, "            - port: %s\n              protocol: TCP\n", yamlString(p))
		}
		b.WriteString("          rules:\n            http:\n              - {}\n")
	}
	if len(ports) > 0 {
		b.WriteString("  ingress:\n    - fromEntities:\n        - \"all\"\n")
		writeHTTP("fromEntities")
	}
	b.WriteString("  egress:\n    - toEntities:\n        - \"all\"\n")
	b.WriteString("    - toEntities:\n        - \"all\"\n      toPorts:\n        - ports:\n            - port: \"53\"\n              protocol: ANY\n          rules:\n            dns:\n              - matchPattern: \"*\"\n")
	if len(ports) > 0 {
		writeHTTP("toEntities")
	}
	return b.String()
}

// parseHTTPPorts reads --http-port values (repeatable or comma-separated).
func parseHTTPPorts(raw []string) ([]uint16, error) {
	seen := map[uint16]bool{}
	var out []uint16
	for _, r := range raw {
		for _, s := range strings.Split(r, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			n, err := strconv.ParseUint(s, 10, 16)
			if err != nil || n == 0 {
				return nil, fmt.Errorf("--http-port must be a port number 1-65535, got %q", s)
			}
			if p := uint16(n); !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}
