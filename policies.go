package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"

	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	ciliumclient "github.com/cilium/cilium/pkg/k8s/client/clientset/versioned"
	"github.com/cilium/cilium/pkg/policy/api"
	"github.com/spf13/pflag"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// namespaceLabel renders a namespace for display: the real name, or
// "all namespaces" for the cluster-wide case (empty string).
func namespaceLabel(namespace string) string {
	if namespace == "" {
		return "all namespaces"
	}
	return namespace
}

// runPolicies lists the live CiliumNetworkPolicy state the candidate policy would
// be diffed against: CNPs in the given namespace (or every namespace), plus
// cluster-wide CCNPs. This is read-only reconnaissance — it proves the RBAC
// and clientset wiring work against the real cluster.
func runPolicies(args []string) {
	fs := pflag.NewFlagSet("policies", pflag.ExitOnError)
	flags := registerCommonFlags(fs)
	registerHubbleAddrFlag(fs)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: %[1]s policies [-n <namespace>|-A]

List live CiliumNetworkPolicy in that namespace (or every namespace, with
--all-namespaces or by omitting --namespace), plus cluster-wide
CiliumClusterwideNetworkPolicy, via the generated Cilium clientset.

Flags:
`, binName)
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n  %[1]s policies -n testing\n  %[1]s policies --all-namespaces\n", binName)
	}
	_ = fs.Parse(args)
	mustApplyConfig(fs)
	checkHubbleAddr("policies")
	namespace := flags.resolveNamespace()

	core, cilium, cfg, err := newClientsets(flags.kubeconfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, binName+" policies: building clients: %v\n", err)
		os.Exit(1)
	}
	warnOnVersionSkew(core, cfg)

	ctx := context.Background()

	cnps, err := cilium.CiliumV2().CiliumNetworkPolicies(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		fmt.Fprintf(os.Stderr, binName+" policies: listing CiliumNetworkPolicies in %s: %v\n", namespaceLabel(namespace), err)
		os.Exit(1)
	}
	fmt.Printf("CiliumNetworkPolicy (%s): %d found\n", namespaceLabel(namespace), len(cnps.Items))
	for _, p := range cnps.Items {
		if namespace == "" {
			fmt.Printf("  - %s/%s\n", p.Namespace, p.Name)
		} else {
			fmt.Printf("  - %s\n", p.Name)
		}
	}

	ccnps, err := cilium.CiliumV2().CiliumClusterwideNetworkPolicies().List(ctx, metav1.ListOptions{})
	if err != nil {
		fmt.Fprintf(os.Stderr, binName+" policies: listing CiliumClusterwideNetworkPolicies: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("CiliumClusterwideNetworkPolicy (cluster-wide): %d found\n", len(ccnps.Items))
	for _, p := range ccnps.Items {
		fmt.Printf("  - %s\n", p.Name)
	}
}

// policySummary is a lightweight, UI-agnostic view of one live CNP/CCNP —
// just enough to list "what's actually running" (ui.go's GET /api/policies,
// backing the Policy Editor's sibling read-only Policies tab) without
// pulling in the full parsed api.Rules the verdict engine needs. Kept in
// policies.go rather than ui.go so it stays next to the clientset calls it
// summarizes, the same split verdict.go/ui.go already use for the verdict
// computation itself.
type policySummary struct {
	Kind             string // "CiliumNetworkPolicy" | "CiliumClusterwideNetworkPolicy"
	Name             string
	Namespace        string // "" for a CCNP — it's cluster-scoped, not namespaced
	Description      string
	IngressRuleCount int
	EgressRuleCount  int
}

// summarizeRuleSpecs reduces a CNP/CCNP's Spec (*api.Rule, singular) and
// Specs (api.Rules, a list) — mutually-optional per the CRD schema, a
// policy can set either or both — down to one description and rule-count
// pair. Multiple descriptions (one per entry in Specs) are joined, since a
// summary list has no room to show them separately; the counts simply sum.
func summarizeRuleSpecs(spec *api.Rule, specs api.Rules) (description string, ingressCount, egressCount int) {
	var all api.Rules
	if spec != nil {
		all = append(all, spec)
	}
	all = append(all, specs...)

	var descriptions []string
	for _, r := range all {
		if r.Description != "" {
			descriptions = append(descriptions, r.Description)
		}
		ingressCount += len(r.Ingress) + len(r.IngressDeny)
		egressCount += len(r.Egress) + len(r.EgressDeny)
	}
	return strings.Join(descriptions, "; "), ingressCount, egressCount
}

// listPolicySummaries lists every live CNP in the given namespace (or every
// namespace when namespace is "") plus every cluster-wide CCNP — the exact
// same two List calls runPolicies/fetchBaselineRules already make, just
// summarized for display instead of printed or parsed into engine rules.
func listPolicySummaries(ctx context.Context, cilium ciliumclient.Interface, namespace string) ([]policySummary, error) {
	var out []policySummary

	cnps, err := cilium.CiliumV2().CiliumNetworkPolicies(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing CiliumNetworkPolicies in %s: %w", namespaceLabel(namespace), err)
	}
	for _, p := range cnps.Items {
		desc, ingressCount, egressCount := summarizeRuleSpecs(p.Spec, p.Specs)
		out = append(out, policySummary{
			Kind:             "CiliumNetworkPolicy",
			Name:             p.Name,
			Namespace:        p.Namespace,
			Description:      desc,
			IngressRuleCount: ingressCount,
			EgressRuleCount:  egressCount,
		})
	}

	ccnps, err := cilium.CiliumV2().CiliumClusterwideNetworkPolicies().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing CiliumClusterwideNetworkPolicies: %w", err)
	}
	for _, p := range ccnps.Items {
		desc, ingressCount, egressCount := summarizeRuleSpecs(p.Spec, p.Specs)
		out = append(out, policySummary{
			Kind:             "CiliumClusterwideNetworkPolicy",
			Name:             p.Name,
			Description:      desc,
			IngressRuleCount: ingressCount,
			EgressRuleCount:  egressCount,
		})
	}

	return out, nil
}

// firstRuleSpec picks the one api.Rule a live CNP/CCNP's Spec/Specs pair
// reduces to for the Policy Editor's "Edit in Policy Editor" feature (ui.go's
// handlePolicyForEdit): Spec if set, else the first entry of Specs, else nil.
// A policy using Specs (plural) to carry more than one independent rule set
// is rare in practice — this is a known v1 simplification (only the first
// rule set loads into the editor; the rest is silently dropped), the same
// spirit as summarizeRuleSpecs joining multiple descriptions together
// instead of modeling them as separate editable rule sets.
func firstRuleSpec(spec *api.Rule, specs api.Rules) *api.Rule {
	if spec != nil {
		return spec
	}
	if len(specs) > 0 {
		return specs[0]
	}
	return nil
}

// needsNodeSelectorOption reports whether Parse() failed only because the
// policy uses fromNodes/toNodes. Matched by the sentinel's message, not
// errors.Is: Parse() re-wraps validation errors into a plain string
// (NewErrParse(fmt.Sprintf(...))), so the sentinel never survives in the chain.
func needsNodeSelectorOption(err error) bool {
	return err != nil && strings.Contains(err.Error(), api.ErrFromToNodesRequiresNodeSelectorOption.Error())
}

// fetchBaselineRules lists the live CNPs (in the given namespace, or every
// namespace when namespace is "") and CCNPs (always cluster-wide — CCNPs
// aren't namespace-scoped to begin with) and converts each to Cilium's
// native api.Rules via the same Parse() method the real agent uses — this is
// what "today's policy" means for the verdict subcommand's baseline
// repository.
//
// Known v1 simplification: a live policy using fromNodes/toNodes is skipped
// (named in the returned list, never silently) instead of failing the whole
// baseline. Cilium's Parse() rejects those unless the process-global
// enable-node-selector-labels option is set, and flipping it here would
// parse them but make them match nothing — Hubble flows carry no node
// labels on remote-node identities — i.e. a quietly wrong verdict. One such
// policy must not block every verdict in its namespace either, so we skip
// and say so. Any other parse error stays fatal.
func fetchBaselineRules(logger *slog.Logger, cilium ciliumclient.Interface, namespace string) (rules api.Rules, skipped []string, err error) {
	live, err := fetchBaselinePolicies(context.Background(), cilium, namespace)
	if err != nil {
		return nil, nil, err
	}
	return live.parse(logger, namespace)
}

// baselinePolicies is the live CNP/CCNP objects fetchBaselineRules parses,
// kept as objects so a capture file (capture.go) can snapshot exactly what
// was in force while its flows were recorded and parse it later through this
// same path, offline.
type baselinePolicies struct {
	CNPs  []ciliumv2.CiliumNetworkPolicy            `json:"cnps"`
	CCNPs []ciliumv2.CiliumClusterwideNetworkPolicy `json:"ccnps"`
}

func fetchBaselinePolicies(ctx context.Context, cilium ciliumclient.Interface, namespace string) (*baselinePolicies, error) {
	cnps, err := cilium.CiliumV2().CiliumNetworkPolicies(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing CiliumNetworkPolicies in %s: %w", namespaceLabel(namespace), err)
	}
	ccnps, err := cilium.CiliumV2().CiliumClusterwideNetworkPolicies().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing CiliumClusterwideNetworkPolicies: %w", err)
	}
	return &baselinePolicies{CNPs: cnps.Items, CCNPs: ccnps.Items}, nil
}

// parse converts every policy with Cilium's own Parse(), skipping
// fromNodes/toNodes ones as fetchBaselineRules documents.
func (b *baselinePolicies) parse(logger *slog.Logger, namespace string) (rules api.Rules, skipped []string, err error) {
	for i := range b.CNPs {
		parsed, err := b.CNPs[i].Parse(logger, "")
		if needsNodeSelectorOption(err) {
			name := b.CNPs[i].Namespace + "/" + b.CNPs[i].Name
			logger.Warn("skipping baseline policy: uses fromNodes/toNodes", "cnp", name)
			skipped = append(skipped, "CiliumNetworkPolicy "+name)
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("parsing CiliumNetworkPolicy %s: %w", b.CNPs[i].Name, err)
		}
		rules = append(rules, parsed...)
	}
	for i := range b.CCNPs {
		parsed, err := b.CCNPs[i].Parse(logger, "")
		if needsNodeSelectorOption(err) {
			logger.Warn("skipping baseline policy: uses fromNodes/toNodes", "ccnp", b.CCNPs[i].Name)
			skipped = append(skipped, "CiliumClusterwideNetworkPolicy "+b.CCNPs[i].Name)
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("parsing CiliumClusterwideNetworkPolicy %s: %w", b.CCNPs[i].Name, err)
		}
		rules = append(rules, parsed...)
	}

	logger.Debug("fetched baseline policies",
		"namespace", namespaceLabel(namespace),
		"cnps", len(b.CNPs),
		"ccnps", len(b.CCNPs),
		"rules", len(rules),
		"skipped", len(skipped),
	)
	return rules, skipped, nil
}
