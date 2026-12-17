package main

// Phase 2 "Replay CLI" from the design doc: diff a candidate policy's
// verdicts against real recent flows. Every sampled flow is judged twice —
// once against today's live CNPs/CCNPs (baseline), once against baseline
// plus the candidate — and by default only the difference is reported,
// matching the design doc's SimulationResult model (newly dropped / newly
// allowed / unchanged); --show-unchanged also prints the UNCHANGED rows.
// --follow keeps judging new flows as they arrive until Ctrl+C, instead of
// stopping after --last.
//
// --namespace is optional: a CiliumNetworkPolicy is always namespace-scoped
// (its EndpointSelector can only ever match pods in its own namespace), so
// one namespace's flows are always the complete picture for one. A
// CiliumClusterwideNetworkPolicy is the opposite by design — it can select
// pods across several namespaces, or all of them — so testing one against
// flows from only one namespace can silently miss a real regression
// elsewhere the CCNP also touches. Omitting --namespace (or passing
// --all-namespaces) samples flows cluster-wide instead, matching hubble
// CLI's own convention for the same tradeoff.
//
// Known v1 simplifications (documented, not silent):
//   - A flow must be allowed by BOTH the destination's ingress policy and
//     the source's egress policy (each side's own distilled policy, queried
//     for the other side as the peer). Egress is judged on endpoints,
//     entities, CIDRs and ports; a toFQDNs selector matches the names Hubble
//     attached to the flow (destination_names, fqdnverdict.go), and a
//     world/CIDR flow with no names under a toFQDNs candidate is not
//     simulated. A flow whose source is outside the cluster has no egress
//     policy to consult.
//   - A world peer carries cidr: labels only for prefixes a live policy
//     references (ipcache), so a toCIDR/toCIDRSet/CIDR-deny prefix that
//     contains the flow's IP but is more specific than its labels can't be
//     judged faithfully: such a flow is not simulated (cidrverdict.go).
//   - DNS queries Hubble recorded are judged like the DNS proxy would
//     (dnsverdict.go). Any other flow behind the L7 proxy (HTTP via Envoy,
//     or a connection-level flow) is only compared on its rules: allowed at
//     L4 on both sides but under different rules is L7_CHANGED
//     (l7RulesFor). Whether an HTTP request passes is decided in Envoy, not
//     the policy map this engine computes.
//   - A flow's source/destination identity must already be a real,
//     currently-allocated identity (Hubble resolves these directly on every
//     flow). Candidate-policy labels with no matching live pod are simply
//     never exercised by any sampled flow — this tool never invents a fake
//     identity for them.
//   - Reply packets of an already-established connection (Hubble's
//     is_reply) are skipped entirely, not judged. Connection tracking always
//     allows them regardless of CNP ingress rules, which only gate new
//     connection establishment — judging replies would misreport normal
//     return traffic as NEWLY_DROPPED.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/pflag"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	"github.com/cilium/cilium/pkg/crypto/certificatemanager"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	envoypolicy "github.com/cilium/cilium/pkg/envoy/policy"
	"github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/identity/identitymanager"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	ciliumclient "github.com/cilium/cilium/pkg/k8s/client/clientset/versioned"
	"github.com/cilium/cilium/pkg/labels"
	"github.com/cilium/cilium/pkg/policy"
	"github.com/cilium/cilium/pkg/policy/api"
	policytypes "github.com/cilium/cilium/pkg/policy/types"
	"github.com/cilium/cilium/pkg/u8proto"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// verdictCounts tallies every flow judged in a run — shared between the
// one-shot and --follow code paths so both print the identical summary shape.
type verdictCounts struct {
	newlyDropped, newlyAllowed, l7Changed, unchanged, notSimulated, replySkipped, total int
}

func runVerdict(args []string) {
	fs := pflag.NewFlagSet("verdict", pflag.ExitOnError)
	flags := registerCommonFlags(fs)
	filterFlags := registerFlowFilterFlags(fs)
	registerHubbleAddrFlag(fs)
	var last uint64
	var follow bool
	var showUnchanged bool
	fs.Uint64Var(&last, "last", 50, "number of recent flows to sample")
	fs.BoolVarP(&follow, "follow", "f", false, "keep judging new flows until Ctrl+C, instead of stopping after --last")
	fs.BoolVar(&showUnchanged, "show-unchanged", false, "also print UNCHANGED rows (deduplicated and grouped last), not just what changed")
	var failOnDropped, failOnAllowed, failOnL7, replaceExisting, perPolicy bool
	var minFlows int
	var format string
	var flowsFiles []string
	fs.StringArrayVar(&flowsFiles, "flows-file", nil, "judge the flows in this capture file ("+binName+" record, or hubble observe -o jsonpb output) instead of Hubble's live buffer; with the capture's own policy snapshot as baseline, no cluster access is needed. Repeatable")
	fs.BoolVar(&failOnDropped, "fail-on-dropped", false, fmt.Sprintf("exit %d if any sampled flow is NEWLY_DROPPED (for CI)", exitVerdictDropped))
	fs.BoolVar(&failOnAllowed, "fail-on-allowed", false, fmt.Sprintf("exit %d if any sampled flow is NEWLY_ALLOWED (for CI; a dropped flow outranks it)", exitVerdictAllowed))
	fs.BoolVar(&failOnL7, "fail-on-l7", false, fmt.Sprintf("exit %d if any sampled flow is L7_CHANGED: allowed at L4 either way, but under different L7 proxy rules (for CI; dropped and newly allowed flows outrank it)", exitVerdictL7))
	fs.IntVar(&minFlows, "min-flows", 0, fmt.Sprintf("exit %d if fewer than this many flows were actually judged (replies and not-simulated flows don't count); 0 disables", exitVerdictTooFewFlows))
	fs.StringVar(&format, "format", formatTable, "output format: table, json or markdown (json/markdown: one-shot only, not with --follow)")
	fs.BoolVar(&replaceExisting, "replace-existing", false, "judge the candidate as REPLACING any live policy with the same kind, namespace and name, instead of being added on top of it — use for edits to an existing policy")
	fs.BoolVar(&perPolicy, "per-policy", false, "judge each CNP/CCNP document on its own instead of all together as one candidate: one section per policy, overall exit code = the worst of them (one-shot only)")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: %[1]s verdict [-n <namespace>|-A] [--pod|--from-*|--to-*|--verdict|--drop-reason-desc|--type ...] [--last N] [-f] <candidate.yaml>... | -

Diffs a candidate CiliumNetworkPolicy/CiliumClusterwideNetworkPolicy against
today's live policy state, judging real recent Hubble flows against both.
Prints NEWLY_DROPPED/NEWLY_ALLOWED/L7_CHANGED rows plus an UNCHANGED count, with a
legend explaining every category that occurred. --show-unchanged also
prints UNCHANGED rows (what's confirmed still working), grouped after the
regressions so those stay the first thing you see.

For a CiliumNetworkPolicy, always pass --namespace: that's the one namespace
whose traffic it can possibly affect. For a CiliumClusterwideNetworkPolicy,
omit --namespace (or pass --all-namespaces) so flows are sampled cluster-wide
— otherwise a regression in a namespace the CCNP also touches, but that you
didn't pass to --namespace, would go completely unsampled and unreported.

--pod/--from-*/--to-*/--verdict/--drop-reason-desc/--type judge only matching flows
(hubble observe's names and semantics, applied in Hubble's query, so all
--last flows match). Anything the candidate does to other traffic is then not
sampled at all: narrow to investigate, not to sign off on a policy.
--verdict is the flow's verdict TODAY, e.g. --verdict DROPPED asks "which of
today's drops would the candidate newly allow?".

By default a candidate is judged ON TOP of the live policy set, including a
live policy with the same name. --replace-existing drops that same-name live
policy first, which is what applying the candidate would really do; without
it, rules an edit removes or narrows still allow traffic and the regression
is not reported.

For CI: --fail-on-dropped exits %[3]d on any NEWLY_DROPPED flow, --fail-on-allowed
exits %[5]d on any NEWLY_ALLOWED flow, --fail-on-l7 exits %[6]d on any L7_CHANGED
flow, --min-flows N exits %[4]d when fewer than N flows were judged (so an empty
sample can't read as a pass), and --format json|markdown prints a
machine-readable result or a PR-comment summary. Errors always exit 1; a
finding outranks a thin sample, a dropped flow outranks a newly allowed one,
and both outrank an L7 change.

A candidate file may hold several documents (e.g. rendered kustomize output):
the items of a List (kind: List, CiliumNetworkPolicyList, ...) are judged like
top-level documents, as kubectl apply would apply them; documents that are not a
CiliumNetworkPolicy/CiliumClusterwideNetworkPolicy are skipped and named in the
output ("Not judged"). A Kubernetes NetworkPolicy is not simulated either. Pass several files, or "-" to read stdin.
By default every policy is judged together as one candidate; --per-policy
judges each on its own (one section per policy) and exits with the worst
result: a dropped flow, then a newly allowed one, then an L7 change, then too
few flows.

%[2]s

Flags:
`, binName, numberFlagHelp, exitVerdictDropped, exitVerdictTooFewFlows, exitVerdictAllowed, exitVerdictL7)
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n  %[1]s verdict -n myapp examples/myapp-merge-ready.yaml\n  %[1]s verdict -n myapp --last 200 examples/myapp-wrong-port.yaml\n  %[1]s verdict -n myapp --follow examples/myapp-merge-ready.yaml\n  %[1]s verdict --all-namespaces examples/ccnp-coredns-merge-ready.yaml\n  %[1]s verdict -n myapp --show-unchanged examples/myapp-merge-ready.yaml\n  %[1]s verdict -n myapp --to-label reserved:kube-apiserver --to-port 443 examples/myapp-merge-ready.yaml\n  %[1]s verdict -n myapp --replace-existing --fail-on-dropped --min-flows 20 --format markdown examples/myapp-merge-ready.yaml\n", binName)
	}
	_ = fs.Parse(args)
	mustApplyConfig(fs)
	checkHubbleAddr("verdict")
	namespace := flags.resolveNamespace()
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, binName+" verdict: usage: "+binName+" verdict [-n <namespace>|-A] [--last N] [-f] <candidate.yaml>... | -")
		os.Exit(1)
	}
	if !validVerdictFormat(format) {
		fmt.Fprintf(os.Stderr, "%s verdict: --format must be %s, %s or %s, got %q\n", binName, formatTable, formatJSON, formatMarkdown, format)
		os.Exit(1)
	}
	if minFlows < 0 {
		fmt.Fprintf(os.Stderr, "%s verdict: --min-flows must be >= 0\n", binName)
		os.Exit(1)
	}
	filter, err := filterFlags.parse()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s verdict: %v\n", binName, err)
		os.Exit(1)
	}
	if len(flowsFiles) > 0 && (follow || !filter.empty()) {
		fmt.Fprintf(os.Stderr, "%s verdict: --flows-file judges a recorded capture: --follow and the flow filter flags (applied inside Hubble) don't apply to it\n", binName)
		os.Exit(1)
	}
	if follow && (format != formatTable || failOnDropped || failOnAllowed || failOnL7 || minFlows > 0 || perPolicy) {
		fmt.Fprintf(os.Stderr, "%s verdict: --format json|markdown, --fail-on-dropped, --fail-on-allowed, --fail-on-l7, --min-flows and --per-policy need a one-shot run, not --follow\n", binName)
		os.Exit(1)
	}

	// Wall clock for the whole run as the user experiences it — client
	// setup, baseline fetch, port-forward and flow sampling included, not
	// just the engine's judging loop, which is rarely the slow part.
	start := time.Now()
	logger := slog.Default()

	docs, sources, skippedDocs, err := loadCandidateDocs(logger, fs.Args(), os.Stdin, namespace)
	if err != nil {
		fmt.Fprintf(os.Stderr, binName+" verdict: %v\n", err)
		os.Exit(1)
	}
	groups := groupCandidates(docs, sources, perPolicy)
	for _, w := range candidateWarnings(flattenCandidateRules(docs)) {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w)
	}

	var runs []groupRun
	if len(flowsFiles) > 0 {
		runs, err = judgeCaptureGroups(logger, flowsFiles, flags.kubeconfig, namespace, showUnchanged, replaceExisting, groups, failOnDropped, failOnAllowed, failOnL7, minFlows, start)
		if err != nil {
			fmt.Fprintf(os.Stderr, binName+" verdict: %v\n", err)
			os.Exit(1)
		}
		printVerdictRuns(runs, skippedDocs, perPolicy, format, minFlows)
		return
	}

	core, cilium, cfg, err := newClientsets(flags.kubeconfig)
	if err != nil {
		fmt.Fprintf(os.Stderr, binName+" verdict: building clients: %v\n", err)
		os.Exit(1)
	}
	warnOnVersionSkew(core, cfg)
	if _, w := applyClusterIPFamilies(context.Background(), core); w != "" {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w)
	}
	target := resolveKubeTarget(flags.kubeconfig, cfg)

	if follow {
		g := groups[0] // --per-policy is rejected with --follow, so there is exactly one
		baselineRuleCount, skipped, replaced, baseline, candidate, err := buildVerdictEnginesWith(logger, core, cilium, namespace, g.rules, replaceExisting)
		if err != nil {
			fmt.Fprintf(os.Stderr, binName+" verdict: %v\n", err)
			os.Exit(1)
		}
		warnSkippedBaseline(skipped)
		defer baseline.close(logger)
		defer candidate.close(logger)
		for _, r := range replaced {
			fmt.Printf("Replacing live %s with the candidate (--replace-existing).\n", r)
		}
		printSkippedDocuments(skippedDocs)

		counts := &verdictCounts{}
		fmt.Printf("Judging %d candidate rule(s) from %s against %d live rule(s) already in %s%s%s — streaming flows live, Ctrl+C to stop.\n\n",
			len(g.rules), g.label, baselineRuleCount, namespaceLabel(namespace), contextLabel(target), filterLabel(filter))

		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		total, err := streamFlows(ctx, core, cfg, namespace, filter, last, func(f *flowpb.Flow) {
			if row := judgeFlow(logger, baseline, candidate, f, counts, showUnchanged); row != nil {
				fmt.Println(row.line(1))
			}
		})
		counts.total = total
		if err != nil {
			fmt.Fprintf(os.Stderr, binName+" verdict: %v\n", err)
			os.Exit(1)
		}
		printVerdictSummary(counts, time.Since(start))
		return
	}

	runs, err = judgeCandidateGroups(logger, cilium, core, cfg, namespace, filter, last, showUnchanged, replaceExisting, groups, failOnDropped, failOnAllowed, failOnL7, minFlows, start, target)
	if err != nil {
		fmt.Fprintf(os.Stderr, binName+" verdict: %v\n", err)
		os.Exit(1)
	}
	printVerdictRuns(runs, skippedDocs, perPolicy, format, minFlows)
}

// printVerdictRuns prints one-shot results in the requested format and
// exits with the worst run's code — the shared tail of a live and a
// --flows-file verdict.
func printVerdictRuns(runs []groupRun, skippedDocs []string, perPolicy bool, format string, minFlows int) {
	codes := make([]int, len(runs))
	for i, r := range runs {
		codes[i] = r.code
		r.comp.skippedDocuments = skippedDocs
	}
	code := worstExitCode(codes)

	// One merged candidate prints exactly as it always has; --per-policy
	// gets its own shape (a section per policy) even for a single policy, so
	// a pipeline parsing the output sees a shape that depends on the flag,
	// never on how many policies a file happened to hold.
	switch {
	case perPolicy && format == formatJSON:
		if err := writeMultiVerdictJSON(os.Stdout, runs, minFlows, code); err != nil {
			fmt.Fprintf(os.Stderr, binName+" verdict: writing JSON: %v\n", err)
			os.Exit(1)
		}
	case perPolicy && format == formatMarkdown:
		writeMultiVerdictMarkdown(os.Stdout, runs, minFlows, code)
	case perPolicy:
		printSkippedDocuments(skippedDocs)
		for i, r := range runs {
			if i > 0 {
				fmt.Println()
			}
			fmt.Println(colorize(ansiBold, "== "+r.label+" =="))
			printVerdictRun(r, minFlows)
		}
		fmt.Printf("\nOverall: %s (exit %d)\n", verdictResult(code), code)
	case format == formatJSON:
		if err := writeVerdictJSON(os.Stdout, runs[0].comp, runs[0].label, runs[0].replaced, minFlows, code); err != nil {
			fmt.Fprintf(os.Stderr, binName+" verdict: writing JSON: %v\n", err)
			os.Exit(1)
		}
	case format == formatMarkdown:
		writeVerdictMarkdown(os.Stdout, runs[0].comp, runs[0].label, runs[0].replaced, minFlows, code)
	default:
		printSkippedDocuments(skippedDocs)
		printVerdictRun(runs[0], minFlows)
	}
	if code != 0 {
		os.Exit(code)
	}
}

// printSkippedDocuments is the table output's skippedDocumentNotes, printed
// once ahead of the verdict, however many policies --per-policy judges.
func printSkippedDocuments(skipped []string) {
	for _, n := range skippedDocumentNotes(skipped, func(s string) string { return s }) {
		fmt.Println(colorize(ansiYellow, n))
	}
	if len(skipped) > 0 {
		fmt.Println()
	}
}

// printVerdictRun is the table output of one judged candidate group.
func printVerdictRun(r groupRun, minFlows int) {
	for _, p := range r.replaced {
		fmt.Printf("Replacing live %s with the candidate (--replace-existing).\n", p)
	}
	printVerdictComputation(r.comp, r.label)
	if r.code == exitVerdictTooFewFlows {
		fmt.Printf("\nOnly %d flow(s) judged, fewer than --min-flows %d: not enough evidence to call this a pass.\n", judgedFlows(r.comp.counts), minFlows)
	}
}

// verdictComputation is the structured result of one one-shot verdict run —
// the single source of truth both the CLI's printed output and the "ui"
// subcommand's JSON API are built from (see printVerdictComputation and
// ui.go's handleVerdict), so the two can never compute a different answer,
// only present the same one differently.
type verdictComputation struct {
	namespace                             string
	filter                                flowFilter // flows were narrowed by this, see flowFilter
	candidateRuleCount, baselineRuleCount int
	flowsRequested                        uint64
	flowsSampled                          int
	counts                                *verdictCounts
	rows                                  []*verdictRow
	rowCounts                             []int    // seen-Nx count, same index as rows
	skippedPolicies                       []string // live baseline policies the engine could not load, see fetchBaselineRules
	skippedDocuments                      []string // CLI only: candidate documents not judged, see loadCandidateDocs
	warnings                              []string // candidateWarnings
	// CLI only: wall clock of the whole run, set by runVerdict (0 = not
	// measured). The UI times its runs browser-side instead, so its clock
	// also covers a --follow-style stream that has no server-side end.
	elapsed time.Duration
	// target is the cluster this run judged, set by the caller that owns the
	// clients (runVerdict, ui.go's handleVerdict) rather than computeVerdictWithMode,
	// which only ever sees already-built clients.
	target kubeTarget
}

// computeVerdictWithMode is the full, self-contained one-shot verdict
// computation: fetches baseline policy, builds both engines, then delegates
// to judgeFlowBatch. The CLI's runVerdict builds its own engines inline
// instead (shared with the --follow path, which this function has no
// equivalent for) — this exists for callers that just want one answer with
// no engine lifecycle to manage themselves, namely the "ui" subcommand's
// HTTP API (see ui.go).
func computeVerdictWithMode(ctx context.Context, logger *slog.Logger, core kubernetes.Interface, cilium ciliumclient.Interface, cfg *rest.Config, namespace string, filter flowFilter, candidateRules api.Rules, last uint64, showUnchanged, replaceExisting bool) (*verdictComputation, error) {
	baselineRuleCount, skipped, _, baseline, candidate, err := buildVerdictEnginesWith(logger, core, cilium, namespace, candidateRules, replaceExisting)
	if err != nil {
		return nil, err
	}
	defer baseline.close(logger)
	defer candidate.close(logger)

	comp, err := judgeFlowBatch(ctx, logger, baseline, candidate, core, cfg, namespace, filter, last, showUnchanged)
	if err != nil {
		return nil, err
	}
	comp.candidateRuleCount = len(candidateRules)
	comp.baselineRuleCount = baselineRuleCount
	comp.skippedPolicies = skipped
	comp.warnings = candidateWarnings(candidateRules)
	return comp, nil
}

// buildVerdictEnginesWith fetches baseline policy and constructs both the
// baseline and baseline+candidate policy.Repository-backed engines — the
// setup step shared by computeVerdictWithMode (one-shot), runVerdict's own
// --follow path, and the "ui" subcommand's streaming handler (see ui.go's
// handleVerdictStream). Callers own closing both engines (defer
// baseline.close/candidate.close) once done with them. Both engines start
// with no known identities — every flow registers its own source/
// destination identity the first time it's judged (verdictEngine.
// addIdentities), rather than pre-seeding from a bounded batch — that's
// what lets --follow/streaming keep working correctly no matter how long it
// runs or how many new identities show up over time.
//
// With replaceExisting (--replace-existing), live rules from a policy the
// candidate also defines (same kind/namespace/name, see
// replaceSameNamePolicies) are left out of the baseline+candidate engine
// only — the baseline engine always keeps today's full live state. replaced
// names the policies dropped.
func buildVerdictEnginesWith(logger *slog.Logger, core kubernetes.Interface, cilium ciliumclient.Interface, namespace string, candidateRules api.Rules, replaceExisting bool) (baselineRuleCount int, skipped, replaced []string, baseline, candidate *verdictEngine, err error) {
	baselineRules, skipped, err := fetchBaselineRules(logger, cilium, namespace)
	if err != nil {
		return 0, nil, nil, nil, nil, fmt.Errorf("fetching baseline policy: %w", err)
	}
	baselineRuleCount, skipped, replaced, baseline, candidate, err = buildVerdictEnginesFromRules(logger, baselineRules, skipped, candidateRules, replaceExisting)
	if err == nil {
		candidate.httpGate = newHTTPGate(core)
	}
	return baselineRuleCount, skipped, replaced, baseline, candidate, err
}

// Probes inspect one bounded, context-owned full policy inventory for
// unverified semantics before constructing engines. Share this exact core
// with buildVerdictEnginesWith, without re-listing and bypassing those checks.
func buildVerdictEnginesFromRules(logger *slog.Logger, baselineRules api.Rules, skipped []string, candidateRules api.Rules, replaceExisting bool) (baselineRuleCount int, skippedOut, replaced []string, baseline, candidate *verdictEngine, err error) {

	baseline, err = newVerdictEngine(logger, baselineRules, identity.IdentityMap{})
	if err != nil {
		return 0, nil, nil, nil, nil, fmt.Errorf("building baseline engine: %w", err)
	}

	candidateBase := baselineRules
	if replaceExisting {
		candidateBase, replaced = replaceSameNamePolicies(baselineRules, candidateRules)
	}
	logger.Debug("building verdict engines",
		"baselineRules", len(baselineRules),
		"candidateRules", len(candidateRules),
		"replaceExisting", replaceExisting,
		"replaced", replaced,
	)
	candidate, err = newVerdictEngine(logger, append(append(api.Rules{}, candidateBase...), candidateRules...), identity.IdentityMap{})
	if err != nil {
		baseline.close(logger)
		return 0, nil, nil, nil, nil, fmt.Errorf("building candidate engine: %w", err)
	}

	return len(baselineRules), skipped, replaced, baseline, candidate, nil
}

// warnSkippedBaseline is the CLI's stderr counterpart to the UI's banner for
// baseline policies fetchBaselineRules skipped.
func warnSkippedBaseline(skipped []string) {
	for _, s := range skipped {
		fmt.Fprintf(os.Stderr, "warning: baseline policy skipped (uses fromNodes/toNodes, not simulated): %s\n", s)
	}
}

// judgeFlowBatch fetches flows for namespace and judges each one against the
// already-built baseline/candidate engines, deduplicating identical rows
// (see judgeFlow/verdictRow.key) and grouping them NEWLY_DROPPED, then
// NEWLY_ALLOWED, then UNCHANGED (only present with showUnchanged). This is
// the one-shot counterpart to runVerdict's --follow loop — same judging
// logic (judgeFlow), batched instead of streamed, and reusable by both the
// CLI and the "ui" subcommand's HTTP API.
func judgeFlowBatch(ctx context.Context, logger *slog.Logger, baseline, candidate *verdictEngine, core kubernetes.Interface, cfg *rest.Config, namespace string, filter flowFilter, last uint64, showUnchanged bool) (*verdictComputation, error) {
	flows, err := fetchFlows(ctx, core, cfg, namespace, filter, last)
	if err != nil {
		return nil, fmt.Errorf("tapping flows: %w", err)
	}
	return judgeFetchedFlows(logger, baseline, candidate, flows, namespace, filter, last, showUnchanged), nil
}

// judgeFetchedFlows is judgeFlowBatch minus the fetch, so a run judging
// several candidates (--per-policy) samples Hubble once and every candidate
// sees the very same flows.
func judgeFetchedFlows(logger *slog.Logger, baseline, candidate *verdictEngine, flows []*flowpb.Flow, namespace string, filter flowFilter, last uint64, showUnchanged bool) *verdictComputation {
	counts := &verdictCounts{}
	order := make([]string, 0, len(flows))
	rowsByKey := map[string]*verdictRow{}
	seen := map[string]int{}
	for _, f := range flows {
		row := judgeFlow(logger, baseline, candidate, f, counts, showUnchanged)
		if row == nil {
			continue
		}
		k := row.key()
		if _, ok := rowsByKey[k]; !ok {
			rowsByKey[k] = row
			order = append(order, k)
		}
		seen[k]++
	}
	counts.total = len(flows)

	comp := &verdictComputation{
		namespace:      namespace,
		filter:         filter,
		flowsRequested: last,
		flowsSampled:   len(flows),
		counts:         counts,
	}
	for _, cat := range []string{"NEWLY_DROPPED", "NEWLY_ALLOWED", "L7_CHANGED", "UNCHANGED"} {
		for _, k := range order {
			if rowsByKey[k].change != cat {
				continue
			}
			comp.rows = append(comp.rows, rowsByKey[k])
			comp.rowCounts = append(comp.rowCounts, seen[k])
		}
	}
	return comp
}

// printVerdictComputation renders a verdictComputation exactly as the CLI's
// one-shot verdict output always has.
func printVerdictComputation(comp *verdictComputation, candidatePath string) {
	if comp.flowsSampled == 0 {
		fmt.Println("no flows observed for " + namespaceLabel(comp.namespace) + filterLabel(comp.filter) + " in Hubble's current buffer — nothing to simulate")
		return
	}

	if uint64(comp.flowsSampled) < comp.flowsRequested {
		fmt.Printf("Judging %d candidate rule(s) from %s against %d live rule(s) already in %s%s%s, using %d of up to %d requested flows — that's every flow Hubble's live buffer currently holds for this scope, not a shortfall in this tool; use --follow to keep sampling over time instead of raising --last.\n\n",
			comp.candidateRuleCount, candidatePath, comp.baselineRuleCount, namespaceLabel(comp.namespace), contextLabel(comp.target), filterLabel(comp.filter), comp.flowsSampled, comp.flowsRequested)
	} else {
		fmt.Printf("Judging %d candidate rule(s) from %s against %d live rule(s) already in %s%s%s, using %d sampled flows.\n\n",
			comp.candidateRuleCount, candidatePath, comp.baselineRuleCount, namespaceLabel(comp.namespace), contextLabel(comp.target), filterLabel(comp.filter), comp.flowsSampled)
	}

	for i, row := range comp.rows {
		fmt.Println(row.line(comp.rowCounts[i]))
	}
	printVerdictSummary(comp.counts, comp.elapsed)
}

// contextLabel is the " on context x" fragment for the CLI's summary lines,
// or "" when the kubeconfig names no context.
func contextLabel(t kubeTarget) string {
	if t.context == "" {
		return ""
	}
	return " on context " + t.context
}

// filterLabel is the " (only flows --to-pod x …)" suffix for the CLI's
// summary lines, or "" when no filter is set.
func filterLabel(d flowFilter) string {
	if d.empty() {
		return ""
	}
	return " (only flows " + d.String() + ")"
}

// verdictRow is one reportable verdict change — NEWLY_DROPPED/NEWLY_ALLOWED
// always, UNCHANGED only when --show-unchanged is set — keyed so identical
// rows across multiple flows (e.g. a kubelet probe firing repeatedly) can be
// deduplicated and shown once with a count.
type verdictRow struct {
	// UNCHANGED can mean allowed in both engines or denied in both. Preserve
	// their actual combined decisions rather than guessing from the delta.
	baselineAllowed, candidateAllowed *bool
	change                            string
	src, dst                          string
	proto                             string
	port                              uint16
	// side says which half of the verdict actually flipped between
	// baseline and candidate: "ingress" (destination's policy), "egress"
	// (source's policy), "both", or "" for UNCHANGED. It's read straight off
	// the engine's own two isAllowed/isEgressAllowed answers, so the UI can
	// tell which workload a fix has to select without guessing from
	// namespaces. Not part of key(): it's fully determined by the same
	// identities/port the key already carries.
	side string
	// srcLabels/dstLabels are the flow endpoints' security-identity labels
	// exactly as Hubble reports them ("k8s:app=foo", "reserved:host", …) —
	// the same labels addEndpointIdentity feeds the engine (minus fqdn: labels
	// withFQDNLabels adds for a candidate's toFQDNs), i.e. what a
	// selector really matches against. Not part of key() for the same reason
	// side isn't.
	srcLabels, dstLabels []string
	// dstService is the Kubernetes Service the flow was addressed to
	// ("ns/name", "" if none), as Hubble resolved it — what --to-service
	// matches, so the UI can offer it as a filter suggestion. Not part of
	// key(): one row's flows can reach the same pod with or without a
	// Service in front, and that doesn't change the verdict.
	dstService string
	// dstNames are the DNS names Hubble recorded for a world/CIDR
	// destination (destination_names), which toFQDNs is judged on
	// (fqdnverdict.go); "reserved:world" alone doesn't say which site a row
	// is about. Part of key(): each name can get its own verdict.
	dstNames []string
	// l7Baseline/l7Candidate name the L7 rules the proxy applies to this
	// flow on each side (joinL7), "" when that side doesn't redirect it.
	l7Baseline, l7Candidate string
	// l7Request is the L7 request this row's verdict was judged on
	// ("DNS api.github.com."), "" for a connection-level row. Part of key():
	// each query name is its own verdict.
	l7Request string
	// l7Judge is "guardbee" when the request verdict is GuardBee's own
	// evaluation of Cilium's Envoy rules (HTTP), "" otherwise. Determined
	// by l7Request, so not part of key().
	l7Judge string
}

// l7Detail is the CLI's bracketed L7 note for a row, "" when neither side
// sends the flow through the proxy.
func (r *verdictRow) l7Detail() string {
	none := func(s string) string {
		if s == "" {
			return "no L7 rules"
		}
		return s
	}
	req := ""
	if r.l7Request != "" {
		req = r.l7Request + "; "
	}
	switch {
	case r.l7Baseline == "" && r.l7Candidate == "":
		return ""
	case r.l7Baseline == r.l7Candidate:
		return "  [L7 " + req + r.l7Candidate + "]"
	default:
		return "  [L7 " + req + none(r.l7Baseline) + " → " + none(r.l7Candidate) + "]"
	}
}

func serviceString(s *flowpb.Service) string {
	if s.GetName() == "" {
		return ""
	}
	if s.GetNamespace() == "" {
		return s.GetName()
	}
	return s.GetNamespace() + "/" + s.GetName()
}

func (r *verdictRow) key() string {
	key := fmt.Sprintf("%s|%s|%s|%s:%d", r.change, r.src, r.dstDisplay(), r.proto, r.port)
	// Rendered endpoint names need not uniquely identify a security identity
	// across a sample. Never merge unchanged-allowed with unchanged-denied.
	if r.baselineAllowed != nil && r.candidateAllowed != nil {
		key += fmt.Sprintf("|%t:%t", *r.baselineAllowed, *r.candidateAllowed)
	}
	return key + "|" + r.l7Baseline + "|" + r.l7Candidate + "|" + r.l7Request
}

// line renders this row, appending a "(seen Nx in this sample)" suffix when
// count > 1 instead of printing the same row once per occurrence.
func (r *verdictRow) line(count int) string {
	suffix := ""
	if count > 1 {
		suffix = fmt.Sprintf("  (seen %dx in this sample)", count)
	}
	return fmt.Sprintf("%s  %s -> %s  %s:%d  %s%s%s",
		colorizePadded(changeColor(r.change), r.change, 13), r.src, r.dstDisplay(), r.proto, r.port, changeExplanation(r.change), r.l7Detail(), suffix)
}

// dstDisplay is dst followed by its DNS names, if any: "reserved:world
// (api.github.com)".
func (r *verdictRow) dstDisplay() string {
	if len(r.dstNames) == 0 {
		return r.dst
	}
	return r.dst + " (" + strings.Join(r.dstNames, ", ") + ")"
}

// judgeFlow is the one piece of judging logic shared by the one-shot and
// --follow code paths: register this flow's identities with both engines,
// skip what can't be simulated, compute both verdicts, tally the result into
// counts, and return a *verdictRow for the caller to print or dedup — always
// for NEWLY_DROPPED/NEWLY_ALLOWED, for UNCHANGED only when showUnchanged is
// set, nil otherwise (skipped/not-simulated, or UNCHANGED without
// showUnchanged).
func judgeFlow(logger *slog.Logger, baseline, candidate *verdictEngine, f *flowpb.Flow, counts *verdictCounts, showUnchanged bool) *verdictRow {
	// Reply packets of an already-established connection are always allowed
	// by Cilium's connection tracking, regardless of CNP ingress rules —
	// those only gate new connection establishment. Judging replies against
	// the policy engine would misreport them as NEWLY_DROPPED.
	if f.GetIsReply().GetValue() {
		counts.replySkipped++
		return nil
	}

	src, dst := f.GetSource(), f.GetDestination()
	if src == nil || dst == nil || src.GetIdentity() == 0 || dst.GetIdentity() == 0 {
		counts.notSimulated++
		return nil
	}
	// An L7 record's request half carries the same L4 tuple as the
	// connection, so it is judged like any flow (whether its port is behind
	// the proxy is read off the engine, below). The response half is the
	// reply direction of an already-allowed request.
	if f.GetL7().GetType() == flowpb.L7FlowType_RESPONSE {
		counts.replySkipped++
		return nil
	}

	// Both engines see the same identities: labelled for every selector on
	// either side, as Cilium labels an IP for all of its live selectors.
	engineDst := withFQDNLabels(dst, f.GetDestinationNames(), append(append([]fqdnSelector(nil), baseline.fqdn...), candidate.fqdn...))
	newIDs := identity.IdentityMap{}
	addEndpointIdentity(newIDs, src)
	addEndpointIdentity(newIDs, engineDst)
	baseline.addIdentities(logger, newIDs)
	candidate.addIdentities(logger, newIDs)

	var key, egressKey policy.Key
	srcNID := engineNID(src)
	dstNID := engineNID(engineDst)
	l4 := f.GetL4()
	var proto string
	switch {
	case l4.GetTCP() != nil:
		proto = "TCP"
		port := uint16(l4.GetTCP().GetDestinationPort())
		// A flow with no concrete destination port can't be queried via
		// isAllowed/Lookup: mapState.lookup's own doc comment requires "a
		// non-wildcard port" in the query key, and WithTCPPort(0) builds
		// exactly that wildcard — querying it doesn't error, but Cilium's
		// own ancestor-LPM walk then only matches other full-wildcard-port
		// entries, silently missing any specific-port rule. Seen in
		// practice on real clusters for UDP flows Hubble reports with
		// DestinationPort 0.
		if port == 0 {
			counts.notSimulated++
			return nil
		}
		key = policy.IngressKey().WithIdentity(srcNID).WithTCPPort(port)
		egressKey = policy.EgressKey().WithIdentity(dstNID).WithTCPPort(port)
	case l4.GetUDP() != nil:
		proto = "UDP"
		port := uint16(l4.GetUDP().GetDestinationPort())
		if port == 0 {
			counts.notSimulated++
			return nil
		}
		key = policy.IngressKey().WithIdentity(srcNID).WithUDPPort(port)
		egressKey = policy.EgressKey().WithIdentity(dstNID).WithUDPPort(port)
	default:
		counts.notSimulated++
		return nil
	}

	baseEpp, err := baseline.distillFor(logger, dstNID)
	if err != nil {
		fmt.Fprintf(os.Stderr, binName+" verdict: baseline: %v\n", err)
		counts.notSimulated++
		return nil
	}
	candEpp, err := candidate.distillFor(logger, dstNID)
	if err != nil {
		fmt.Fprintf(os.Stderr, binName+" verdict: candidate: %v\n", err)
		counts.notSimulated++
		return nil
	}

	// A connection needs BOTH the destination's ingress policy and the
	// source's egress policy to allow it. Egress is queried on the source
	// identity's own distilled policy, keyed by the destination as the peer.
	baseSrcEpp, err := baseline.distillFor(logger, srcNID)
	if err != nil {
		fmt.Fprintf(os.Stderr, binName+" verdict: baseline: %v\n", err)
		counts.notSimulated++
		return nil
	}
	candSrcEpp, err := candidate.distillFor(logger, srcNID)
	if err != nil {
		fmt.Fprintf(os.Stderr, binName+" verdict: candidate: %v\n", err)
		counts.notSimulated++
		return nil
	}

	baseIn, baseEg := isAllowed(baseEpp, key), isEgressAllowed(baseSrcEpp, egressKey)
	candIn, candEg := isAllowed(candEpp, key), isEgressAllowed(candSrcEpp, egressKey)

	// A DNS request record names its query, so it is judged the way the DNS
	// proxy would (dnsverdict.go), on the egress half, the only side Cilium
	// accepts DNS rules on. A changed DNS rule set then yields a verdict on
	// this query rather than L7_CHANGED.
	var request, judge string
	dnsJudged, httpJudged := false, false
	baseL7In, candL7In := l7RulesFor(baseEpp, key, srcNID), l7RulesFor(candEpp, key, srcNID)
	baseL7Eg, candL7Eg := l7RulesFor(baseSrcEpp, egressKey, dstNID), l7RulesFor(candSrcEpp, egressKey, dstNID)
	proxied := baseL7In != "" || candL7In != "" || baseL7Eg != "" || candL7Eg != ""
	// An HTTP request record is judged against Cilium's Envoy rules on both
	// halves (httpverdict.go); marked as GuardBee's match, since Envoy's
	// own matching is C++.
	if h := f.GetL7().GetHttp(); h != nil && proxied {
		if reason := candidate.httpNotJudgedReason(); reason != "" {
			request = "HTTP requests not judged: " + reason
		} else if req, err := httpRequestFromHubble(h); err == nil {
			bIn, bInOK := httpRequestVerdict(baseEpp, key, srcNID, req)
			cIn, cInOK := httpRequestVerdict(candEpp, key, srcNID, req)
			bEg, bEgOK := httpRequestVerdict(baseSrcEpp, egressKey, dstNID, req)
			cEg, cEgOK := httpRequestVerdict(candSrcEpp, egressKey, dstNID, req)
			if bInOK && cInOK && bEgOK && cEgOK {
				httpJudged = true
				request = "HTTP " + req.method + " " + req.path + " (matched by GuardBee, not Envoy)"
				judge = "guardbee"
				baseIn, candIn = baseIn && bIn, candIn && cIn
				baseEg, candEg = baseEg && bEg, candEg && cEg
			} else {
				request = "HTTP " + req.method + " " + req.path + " not judged: rules outside what GuardBee models (see README)"
			}
		}
	}
	if q := f.GetL7().GetDns().GetQuery(); q != "" && (baseL7Eg != "" || candL7Eg != "") {
		baseOK, baseJudged := dnsQueryVerdict(baseSrcEpp, egressKey, dstNID, q)
		candOK, candJudged := dnsQueryVerdict(candSrcEpp, egressKey, dstNID, q)
		if baseJudged && candJudged {
			dnsJudged = true
			request = "DNS " + q
			baseEg, candEg = baseEg && baseOK, candEg && candOK
		}
	}
	baseAllow := baseIn && baseEg
	candAllow := candIn && candEg

	// Without destination_names (the source's DNS doesn't go through the DNS
	// proxy) nothing says whether the candidate's toFQDNs would select this
	// IP, so a drop on egress is withheld rather than reported. Only
	// selectors of rules selecting this source could lift its egress drop;
	// another workload's toFQDNs must not hide it.
	if baseAllow && !candEg && fqdnSelectsSource(candidate.fqdn, src) && len(f.GetDestinationNames()) == 0 && fqdnCandidate(dst) {
		counts.notSimulated++
		return nil
	}
	// A CIDR prefix more specific than the world peer's cidr: label can't be
	// matched faithfully (cidrverdict.go): withheld on either engine, since
	// a baseline rule hits the same blind spot.
	if cidrUnlabeled(candidate.cidr, f) || cidrUnlabeled(baseline.cidr, f) {
		counts.notSimulated++
		return nil
	}

	// The L7 rules the proxy applies on each half, "" when not redirected.
	// Only meaningful while L4 allows, so a both-denied flow stays UNCHANGED.
	l7Differs := baseAllow && candAllow && !httpJudged && (baseL7In != candL7In || (!dnsJudged && baseL7Eg != candL7Eg))

	var change string
	switch {
	case baseAllow == candAllow && !l7Differs:
		change = "UNCHANGED"
		counts.unchanged++
	case l7Differs:
		change = "L7_CHANGED"
		counts.l7Changed++
	case candAllow:
		change = "NEWLY_ALLOWED"
		counts.newlyAllowed++
	default:
		change = "NEWLY_DROPPED"
		counts.newlyDropped++
	}

	if change == "UNCHANGED" && !showUnchanged {
		return nil
	}
	var side string
	inFlipped, egFlipped := baseIn != candIn, baseEg != candEg
	if change == "L7_CHANGED" {
		inFlipped, egFlipped = baseL7In != candL7In, baseL7Eg != candL7Eg
	}
	switch {
	case change == "UNCHANGED":
	case inFlipped && egFlipped:
		side = "both"
	case inFlipped:
		side = "ingress"
	case egFlipped:
		side = "egress"
	}
	return &verdictRow{
		baselineAllowed: &baseAllow, candidateAllowed: &candAllow,
		change: change, src: endpointString(src), dst: endpointString(dst), proto: proto, port: key.DestPort,
		side: side, srcLabels: src.GetLabels(), dstLabels: dst.GetLabels(),
		dstService: serviceString(f.GetDestinationService()),
		dstNames:   fqdnDisplayNames(dst, f.GetDestinationNames()),
		l7Baseline: joinL7(baseL7In, baseL7Eg), l7Candidate: joinL7(candL7In, candL7Eg),
		l7Request: request, l7Judge: judge,
	}
}

// httpNotJudgedReason is the candidate engine's httpGate, "" when unset.
func (e *verdictEngine) httpNotJudgedReason() string {
	if e.httpGate == nil {
		return ""
	}
	return e.httpGate()
}

// joinL7 labels each half's L7 rules with the side that applies them.
func joinL7(in, eg string) string {
	var parts []string
	if in != "" {
		parts = append(parts, "ingress: "+in)
	}
	if eg != "" {
		parts = append(parts, "egress: "+eg)
	}
	return strings.Join(parts, " | ")
}

// changeExplanation gives a one-line, non-jargon reason for a row, printed
// inline so a reader doesn't need the legend to understand a single row.
func changeExplanation(change string) string {
	switch change {
	case "NEWLY_DROPPED":
		return "(currently allowed; this candidate would start blocking it)"
	case "UNCHANGED":
		return "(same with or without this candidate)"
	case "NEWLY_ALLOWED":
		return "(currently blocked; this candidate would start allowing it)"
	case "L7_CHANGED":
		return "(still allowed at L4; the L7 proxy's request rules for it change)"
	default:
		return ""
	}
}

func printVerdictSummary(counts *verdictCounts, elapsed time.Duration) {
	fmt.Printf("\n%d flows sampled: %s unchanged, %s newly dropped, %s newly allowed, %s L7 changed, %s not simulated, %s reply (skipped)\n",
		counts.total,
		colorize(changeColor("UNCHANGED"), fmt.Sprintf("%d", counts.unchanged)),
		colorize(changeColor("NEWLY_DROPPED"), fmt.Sprintf("%d", counts.newlyDropped)),
		colorize(changeColor("NEWLY_ALLOWED"), fmt.Sprintf("%d", counts.newlyAllowed)),
		colorize(changeColor("L7_CHANGED"), fmt.Sprintf("%d", counts.l7Changed)),
		colorize(ansiGray, fmt.Sprintf("%d", counts.notSimulated)),
		colorize(ansiGray, fmt.Sprintf("%d", counts.replySkipped)),
	)
	fmt.Println(colorize(ansiGray, "completed in "+formatElapsed(elapsed)))

	if counts.newlyDropped > 0 {
		fmt.Printf("\n%s\n", colorize(ansiBold+ansiRed,
			fmt.Sprintf("%d real flow(s) would BREAK if this candidate merged as-is — review the NEWLY_DROPPED rows above before shipping it.", counts.newlyDropped)))
	}
	printVerdictLegend(counts)
}

// formatElapsed rounds a run's duration to what a human cares about
// ("3.2s", "1m4.5s") instead of time.Duration's nanosecond default.
func formatElapsed(d time.Duration) string {
	return d.Round(100 * time.Millisecond).String()
}

// printVerdictLegend explains only the categories that actually showed up in
// counts this run — a clean pass with zero NEWLY_ALLOWED/not-simulated/reply
// rows doesn't need those three lines explained. UNCHANGED's line only
// appears if something besides UNCHANGED happened too, since an all-UNCHANGED
// run needs no legend at all.
func printVerdictLegend(counts *verdictCounts) {
	anyChange := counts.newlyDropped > 0 || counts.newlyAllowed > 0 || counts.l7Changed > 0
	if !anyChange && counts.notSimulated == 0 && counts.replySkipped == 0 {
		return
	}

	fmt.Println("\nLegend:")
	if anyChange {
		fmt.Printf("  %s       verdict is the same with or without the candidate.\n", colorize(changeColor("UNCHANGED"), "UNCHANGED"))
	}
	if counts.newlyDropped > 0 {
		fmt.Printf("  %s   currently allowed, the candidate would block it — a regression to review before merging.\n", colorize(changeColor("NEWLY_DROPPED"), "NEWLY_DROPPED"))
	}
	if counts.newlyAllowed > 0 {
		fmt.Printf("  %s   currently blocked, the candidate would allow it — expected if that's the policy's purpose, worth a second look if not.\n", colorize(changeColor("NEWLY_ALLOWED"), "NEWLY_ALLOWED"))
	}
	if counts.l7Changed > 0 {
		fmt.Printf("  %s      allowed at L4 either way, but the L7 proxy (Envoy / DNS proxy) now applies different request rules to it; DNS queries and HTTP requests Hubble recorded are judged on rows of their own — review the rules in brackets.\n", colorize(changeColor("L7_CHANGED"), "L7_CHANGED"))
	}
	if counts.notSimulated > 0 {
		fmt.Printf("  %s   unresolved-identity or portless flows, flows to an IP with no DNS name Hubble knows that a toFQDNs candidate would drop, or world flows under a CIDR prefix more specific than any cidr: label Hubble has for them; this engine doesn't judge those (see README).\n", colorize(ansiGray, "not simulated"))
	}
	if counts.replySkipped > 0 {
		fmt.Printf("  %s established-connection replies; connection tracking always allows these regardless of policy.\n", colorize(ansiGray, "reply (skipped)"))
	}
}

// localIDs maps (scope, label set) to the engine-side numeric identity used
// for node-scoped identities — see engineNID.
var localIDs = struct {
	sync.Mutex
	byKey map[string]identity.NumericIdentity
	next  map[identity.NumericIdentity]uint32
}{byKey: map[string]identity.NumericIdentity{}, next: map[identity.NumericIdentity]uint32{}}

// engineNID returns the numeric identity this tool's engines use for a flow
// endpoint. Global and reserved identities are cluster-wide, so their real
// number is used unchanged. Local-scope (CIDR/world, 1<<24+) and
// remote-node-scope identities are allocated independently by EACH node's
// agent: the same number means different labels on different nodes, and
// hubble-relay merges every node's flows. Keying the engine by that number
// (first-seen labels winning) silently attached the wrong labels to later
// flows — seen live as a CCNP's toEntities: kube-apiserver deny landing on
// the wrong destination depending on which nodes' flows were sampled. So
// these get a synthetic number per distinct label set, scope bits kept
// because Cilium treats the scope itself as meaningful.
func engineNID(ep *flowpb.Endpoint) identity.NumericIdentity {
	nid := identity.NumericIdentity(ep.GetIdentity())
	scope := nid.Scope()
	if scope == identity.IdentityScopeGlobal {
		return nid
	}
	lbls := append([]string(nil), ep.GetLabels()...)
	sort.Strings(lbls)
	key := fmt.Sprintf("%d|%s", scope, strings.Join(lbls, ","))

	localIDs.Lock()
	defer localIDs.Unlock()
	if id, ok := localIDs.byKey[key]; ok {
		return id
	}
	localIDs.next[scope]++
	id := scope | identity.NumericIdentity(localIDs.next[scope])
	localIDs.byKey[key] = id
	return id
}

// addEndpointIdentity records the (numeric identity, labels) pair Hubble has
// already resolved on a flow endpoint. Real flows always carry real,
// currently-allocated identities, so this needs no separate CiliumIdentity
// lookup.
func addEndpointIdentity(ids identity.IdentityMap, ep *flowpb.Endpoint) {
	if ep == nil || ep.GetIdentity() == 0 {
		return
	}
	ids[engineNID(ep)] = labels.ParseLabelArray(ep.GetLabels()...)
}

// parseCandidateFile reads a local CiliumNetworkPolicy or
// CiliumClusterwideNetworkPolicy YAML file and converts it to Cilium's
// native api.Rules via the same Parse() the real agent uses.
// parseCandidateYAML parses a
// CiliumNetworkPolicy/CiliumClusterwideNetworkPolicy from in-memory YAML
// bytes via the same Parse() the real agent uses. Usable directly against
// pasted/uploaded YAML (the "ui" subcommand's web form, see ui.go) without
// needing a file on disk.
//
// raw may hold several "---"-separated documents, like a file passed to
// kubectl apply -f: each is decoded/gated/Parse()d on its own and their
// rules are judged together as one candidate. That's what lets a candidate
// ship alongside a narrow per-workload exception policy (the UI's verdict-row
// Allow/Deny button appends exactly that) and have Cilium's own engine
// combine them — allows union across policies, a deny beats any allow —
// rather than this tool merging them by hand.
func parseCandidateYAML(logger *slog.Logger, raw []byte, defaultNamespace string) (api.Rules, error) {
	docs, _, err := parseCandidateDocs(logger, raw, defaultNamespace, false)
	return flattenCandidateRules(docs), err
}

// candidateDoc is one parsed CNP/CCNP document of a candidate file: the
// identity --per-policy reports it under, and the rules Cilium's own Parse()
// produced for it.
type candidateDoc struct {
	kind, name, namespace string
	rules                 api.Rules
	source                string // the file (or "stdin") it came from; set by the CLI loader
}

// display is the policy as a reader names it: "CiliumNetworkPolicy ns/name",
// or "CiliumClusterwideNetworkPolicy name" for a cluster-scoped one.
func (d candidateDoc) display() string {
	if d.namespace == "" {
		return d.kind + " " + d.name
	}
	return d.kind + " " + d.namespace + "/" + d.name
}

func flattenCandidateRules(docs []candidateDoc) api.Rules {
	var rules api.Rules
	for _, d := range docs {
		rules = append(rules, d.rules...)
	}
	return rules
}

// parseCandidateDocs does parseCandidateYAML's work, keeping each document's
// rules apart. With skipNonPolicy, documents whose kind is not a CNP/CCNP
// are left out and described in skipped ("kind name") instead of failing the
// run; a file with no policy at all still fails, so a wrong path can't read
// as an empty pass.
//
// A list document (kind: List, CiliumNetworkPolicyList, …) is expanded the
// way kubectl apply expands it, and each item goes through exactly what a
// top-level document does. Skipping a List as a non-policy bystander let a
// policy wrapped in one ship unjudged past --fail-on-dropped.
func parseCandidateDocs(logger *slog.Logger, raw []byte, defaultNamespace string, skipNonPolicy bool) (policies []candidateDoc, skipped []string, err error) {
	docs, err := splitYAMLDocuments(raw)
	if err != nil {
		return nil, nil, err
	}
	if len(docs) == 0 {
		// Nothing but whitespace/comments — let decodeCandidateYAML produce
		// the same "unsupported kind" error a single empty document always did.
		docs = [][]byte{raw}
	}
	var visit func(doc []byte, where string) error
	visit = func(doc []byte, where string) error {
		wrap := func(err error) error {
			if where == "" {
				return err
			}
			return fmt.Errorf("%s: %w", where, err)
		}
		items, isList, err := listItems(doc)
		if err != nil {
			return wrap(err)
		}
		if isList {
			for j, item := range items {
				itemWhere := fmt.Sprintf("item %d", j+1)
				if where != "" {
					itemWhere = where + ", " + itemWhere
				}
				if err := visit(item, itemWhere); err != nil {
					return err
				}
			}
			return nil
		}
		if skipNonPolicy {
			var meta struct {
				Kind     string `json:"kind"`
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
			}
			// A document that doesn't even unmarshal falls through to
			// decodeCandidateYAML, which reports the real error.
			if yaml.Unmarshal(doc, &meta) == nil && meta.Kind != policyKindCNP && meta.Kind != policyKindCCNP {
				skipped = append(skipped, strings.TrimSpace(meta.Kind+" "+meta.Metadata.Name))
				return nil
			}
		}
		decoded, err := decodeCandidateYAML(doc, defaultNamespace)
		var docRules api.Rules
		if err == nil {
			docRules, err = decoded.parse(logger)
		}
		if err != nil {
			return wrap(err)
		}
		policies = append(policies, candidateDoc{kind: decoded.kind, name: decoded.name, namespace: decoded.namespace, rules: docRules})
		return nil
	}
	for i, doc := range docs {
		where := ""
		if len(docs) > 1 {
			where = fmt.Sprintf("document %d", i+1)
		}
		if err := visit(doc, where); err != nil {
			return nil, nil, err
		}
	}
	// Checked for the UI path too since list expansion: an empty List is no
	// longer an "unsupported kind" error, and must not read as an empty
	// candidate.
	if len(policies) == 0 {
		msg := "no CiliumNetworkPolicy or CiliumClusterwideNetworkPolicy document found"
		if len(skipped) > 0 {
			msg += " (skipped: " + strings.Join(skipped, ", ") + ")"
		}
		return nil, nil, errors.New(msg)
	}
	return policies, skipped, nil
}

// listItems reports whether doc is a list and returns its items, decided the
// way kubectl decides it (apimachinery's unstructuredJSONScheme): any object
// with an "items" field is a list, whatever its kind. An item with neither
// kind nor apiVersion inherits them from the list (CiliumNetworkPolicyList
// → CiliumNetworkPolicy), as kubectl does; without that, such an item would
// be skipped here as kind "" but still applied by kubectl.
func listItems(doc []byte) (items [][]byte, isList bool, err error) {
	asJSON, err := yaml.YAMLToJSON(doc)
	if err != nil {
		// Not this function's error to report: decodeCandidateYAML gives the
		// real one for a document that doesn't parse.
		return nil, false, nil
	}
	var list struct {
		APIVersion string          `json:"apiVersion"`
		Kind       string          `json:"kind"`
		Items      json.RawMessage `json:"items"`
	}
	if json.Unmarshal(asJSON, &list) != nil || list.Items == nil {
		return nil, false, nil
	}
	var raws []map[string]any
	if err := json.Unmarshal(list.Items, &raws); err != nil {
		return nil, true, fmt.Errorf("%s items: %w", list.Kind, err)
	}
	for _, item := range raws {
		if item["kind"] == nil && item["apiVersion"] == nil {
			item["kind"] = strings.TrimSuffix(list.Kind, "List")
			item["apiVersion"] = list.APIVersion
		}
		b, err := json.Marshal(item)
		if err != nil {
			return nil, true, err
		}
		items = append(items, b)
	}
	return items, true, nil
}

// splitYAMLDocuments splits a multi-document YAML stream on "---",
// dropping documents that are empty or comment-only.
func splitYAMLDocuments(raw []byte) ([][]byte, error) {
	reader := utilyaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(raw)))
	var docs [][]byte
	for {
		doc, err := reader.Read()
		if err == io.EOF {
			return docs, nil
		}
		if err != nil {
			return nil, fmt.Errorf("splitting YAML documents: %w", err)
		}
		var content map[string]any
		if err := yaml.Unmarshal(doc, &content); err == nil && len(content) == 0 {
			continue
		}
		docs = append(docs, doc)
	}
}

// decodedCandidate is the raw kind/name/namespace/rule-spec a candidate
// CNP/CCNP's YAML carries, before Cilium's own Parse() turns it into
// engine-ready api.Rules. Split out of parseCandidateYAML so a second
// caller (ui.go's handlePolicyParse, backing the Policy Editor's YAML
// import/hand-edit path) can get at kind/name/namespace/rule — which
// convertRuleToPolicyModel needs — without duplicating the
// CNP-vs-CCNP-vs-unknown-kind switch below a second time.
type decodedCandidate struct {
	kind      string
	name      string
	namespace string
	// rule is firstRuleSpec(spec, specs) — the same v1 simplification
	// handlePolicyForEdit already applies to a live policy's Spec/Specs
	// pair (policies.go), carried over here for a pasted/hand-edited
	// candidate's Spec/Specs pair too.
	rule *api.Rule
	// parse converts the full decoded CNP/CCNP (both Spec and Specs, not
	// just the first entry rule carries) into Cilium's own api.Rules via
	// its generated .Parse() — deferred to a closure rather than done
	// eagerly, since the /api/policy/validate path validates while
	// handlePolicyParse needs it, but handlePolicyForEdit's live-policy
	// analog never does.
	parse func(logger *slog.Logger) (api.Rules, error)
}

const (
	policyKindCNP  = "CiliumNetworkPolicy"
	policyKindCCNP = "CiliumClusterwideNetworkPolicy"
)

func decodeCandidateYAML(raw []byte, defaultNamespace string) (*decodedCandidate, error) {
	var kindOnly struct {
		Kind string `json:"kind"`
	}
	if err := yaml.Unmarshal(raw, &kindOnly); err != nil {
		return nil, fmt.Errorf("reading kind: %w", err)
	}

	// checkRawFieldGates runs once here, kind-agnostically — a CNP and a
	// CCNP candidate share the same spec/specs shape, and this check (see
	// compat.go) operates on that raw shape directly, not on anything
	// CNP/CCNP-specific, so there's nothing to gain from duplicating it in
	// both branches below the way checkFeatureGates' typed check is.
	if err := checkRawFieldGates(raw, pinnedCiliumVersion); err != nil {
		return nil, err
	}

	switch kindOnly.Kind {
	case policyKindCNP:
		var cnp ciliumv2.CiliumNetworkPolicy
		if err := yaml.Unmarshal(raw, &cnp); err != nil {
			return nil, err
		}
		if cnp.ObjectMeta.Namespace == "" {
			// A CiliumNetworkPolicy is always namespace-scoped — it needs a
			// namespace from somewhere. defaultNamespace is "" whenever
			// --namespace was omitted or --all-namespaces was passed, which
			// only makes sense for a CiliumClusterwideNetworkPolicy
			// candidate; a namespaced CNP candidate must set its own
			// metadata.namespace in that case, or pass --namespace instead.
			if defaultNamespace == "" {
				return nil, fmt.Errorf("this CiliumNetworkPolicy candidate has no metadata.namespace, and no namespace was given to default it to — set metadata.namespace in the candidate, or pass --namespace <ns>")
			}
			cnp.ObjectMeta.Namespace = defaultNamespace
		}
		// Phase 2 adaptive gating (compat.go) runs here, on the raw
		// Spec/Specs, before anyone calls .Parse() — Parse() itself never
		// rejects a deprecated construct like FromRequires/ToRequires, it
		// silently drops it while building the real api.Rule (see
		// compat.go's doc comment), so checking Parse()'s own output
		// would always find an already-empty field and never catch
		// anything. Checked here (decode time) rather than only inside
		// the parse closure below so both callers — parseCandidateYAML's
		// wrapper and ui.go's handlePolicyParse, which calls
		// decoded.parse() directly — are covered by one check.
		if err := checkFeatureGates(rawRules(cnp.Spec, cnp.Specs), pinnedCiliumVersion); err != nil {
			return nil, err
		}
		return &decodedCandidate{
			kind:      kindOnly.Kind,
			name:      cnp.ObjectMeta.Name,
			namespace: cnp.ObjectMeta.Namespace,
			rule:      firstRuleSpec(cnp.Spec, cnp.Specs),
			parse:     func(logger *slog.Logger) (api.Rules, error) { return cnp.Parse(logger, "") },
		}, nil
	case policyKindCCNP:
		var ccnp ciliumv2.CiliumClusterwideNetworkPolicy
		if err := yaml.Unmarshal(raw, &ccnp); err != nil {
			return nil, err
		}
		if err := checkFeatureGates(rawRules(ccnp.Spec, ccnp.Specs), pinnedCiliumVersion); err != nil {
			return nil, err
		}
		return &decodedCandidate{
			kind:  kindOnly.Kind,
			name:  ccnp.ObjectMeta.Name,
			rule:  firstRuleSpec(ccnp.Spec, ccnp.Specs),
			parse: func(logger *slog.Logger) (api.Rules, error) { return ccnp.Parse(logger, "") },
		}, nil
	default:
		return nil, fmt.Errorf("unsupported kind %q (expected CiliumNetworkPolicy or CiliumClusterwideNetworkPolicy)", kindOnly.Kind)
	}
}

// isAllowed reports the verdict for key. Uses Lookup (not Get) because Get is
// an exact-match-only lookup and misses broader covering entries — e.g. a
// rule that allows a peer on every port (no ToPorts) produces a wildcard-port
// entry; Get wouldn't find it for a specific-port query, Lookup's LPM match
// does. Only a true miss (no covering entry at any specificity) falls back
// to the endpoint's own default mode (default-allow if no policy selects it,
// default-deny if one does) — most namespaces have no CNPs at all, and that
// must read as allow.
func isAllowed(epp *policy.EndpointPolicy, key policy.Key) bool {
	if entry, _, found := epp.Lookup(key); found {
		return entry.IsAllow()
	}
	return !epp.SelectorPolicy.IngressPolicyEnabled
}

// isEgressAllowed is isAllowed's egress twin: same Lookup, but a true miss
// falls back to the source endpoint's own egress default mode.
func isEgressAllowed(epp *policy.EndpointPolicy, key policy.Key) bool {
	if entry, _, found := epp.Lookup(key); found {
		return entry.IsAllow()
	}
	return !epp.SelectorPolicy.EgressPolicyEnabled
}

// l7RulesFor names the L7 rules the proxy applies to key's traffic, "" when
// Cilium's own MapState entry for key is not a proxy redirect. Whether the
// traffic is redirected is Cilium's answer (Lookup); this only reads which
// rules the redirect carries off the L4Filters it was computed from, so
// baseline and candidate can be compared and shown. It does not judge any
// request against them.
func l7RulesFor(epp *policy.EndpointPolicy, key policy.Key, peer identity.NumericIdentity) string {
	entry, _, found := epp.Lookup(key)
	if !found || !entry.IsAllow() || !entry.IsRedirectEntry() {
		return ""
	}
	dir := &epp.SelectorPolicy.L4Policy.Egress
	if key.IsIngress() {
		dir = &epp.SelectorPolicy.L4Policy.Ingress
	}
	port := key.DestPort
	seen := map[string]bool{}
	for f := range dir.Filters() {
		if f.U8Proto != key.Nexthdr && f.U8Proto != 0 {
			continue
		}
		if f.Port != 0 && (port < f.Port || port > max(f.Port, f.EndPort)) {
			continue
		}
		for cs, psp := range f.PerSelectorPolicies {
			if psp != nil && psp.IsRedirect() && cs.Selects(peer) {
				for _, d := range describeL7(psp) {
					seen[d] = true
				}
			}
		}
	}
	if len(seen) == 0 {
		// Redirected, but no filter named the rules: still distinct from "".
		return "L7 proxy"
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return strings.Join(out, "; ")
}

// describeL7 renders one selector's L7 rules for a reader, one string per
// rule, e.g. "HTTP GET /healthz", "DNS *.example.com".
func describeL7(psp *policy.PerSelectorPolicy) []string {
	var out []string
	for _, h := range psp.HTTP {
		parts := []string{"HTTP"}
		for _, s := range []string{h.Method, h.Path, h.Host} {
			if s != "" {
				parts = append(parts, s)
			}
		}
		for _, hdr := range h.Headers {
			parts = append(parts, "header "+hdr)
		}
		for _, hm := range h.HeaderMatches {
			parts = append(parts, "header "+hm.Name)
		}
		if len(parts) == 1 {
			parts = append(parts, "any request")
		}
		out = append(out, strings.Join(parts, " "))
	}
	for _, d := range psp.DNS {
		out = append(out, "DNS "+d.MatchName+d.MatchPattern)
	}
	if l := psp.GetListener(); l != "" {
		out = append(out, "listener "+l)
	}
	if len(psp.ServerNames) > 0 {
		names := make([]string, 0, len(psp.ServerNames))
		for n := range psp.ServerNames {
			names = append(names, n)
		}
		sort.Strings(names)
		out = append(out, "TLS SNI "+strings.Join(names, ","))
	}
	return out
}

// noopPolicyMetrics is a minimal types.PolicyMetrics implementation — this
// CLI has no Prometheus registry to report rule add/remove counts to.
type noopPolicyMetrics struct{}

func (noopPolicyMetrics) AddRule(policytypes.PolicyEntry) {}
func (noopPolicyMetrics) DelRule(policytypes.PolicyEntry) {}

// verdictOwner is a minimal policy.PolicyOwner stub — DistillPolicy needs an
// "endpoint" to distill for, but doesn't need a real one to compute verdicts.
type verdictOwner struct {
	id identity.NumericIdentity
}

func (o verdictOwner) GetID() uint64                                               { return uint64(o.id) }
func (verdictOwner) GetIngressNamedPort(name string, proto u8proto.U8proto) uint16 { return 0 }
func (o verdictOwner) PolicyDebug(msg string, attrs ...any) {
	if debugLogging {
		slog.Default().Debug(msg, append([]any{"endpointID", uint64(o.id)}, attrs...)...)
	}
}
func (verdictOwner) IsHost() bool                                { return false }
func (verdictOwner) PreviousMapStateSizes() policy.MapStateSizes { return policy.MapStateSizes{} }
func (verdictOwner) RegenerateIfAlive(_ *regeneration.ExternalRegenerationMetadata) <-chan bool {
	return nil
}

// verdictEngine wraps a policy.Repository built from a fixed rule set, with
// identities registered incrementally as flows are judged (see
// addIdentities) rather than pre-seeded from a bounded batch — this is what
// lets --follow keep working correctly indefinitely. Distilled EndpointPolicy
// per destination identity is cached, since many flows share a destination.
type verdictEngine struct {
	repo       *policy.Repository
	identities identity.IdentityMap
	cache      map[identity.NumericIdentity]*policy.EndpointPolicy
	// fqdn is every toFQDNs selector in this engine's rules (fqdnverdict.go).
	fqdn []fqdnSelector
	// cidr is every rule's CIDR prefixes, with its subject (cidrverdict.go).
	cidr []cidrRulePrefixes
	// httpGate (set on the candidate engine) says why HTTP requests can't
	// be judged on this cluster, "" when they can; nil means they can
	// (tests, no cluster). See newHTTPGate.
	httpGate func() string
}

func newVerdictEngine(logger *slog.Logger, rules api.Rules, identities identity.IdentityMap) (*verdictEngine, error) {
	idMgr := identitymanager.NewIDManager(logger)
	repo := policy.NewPolicyRepository(
		logger,
		nil,
		nil,
		envoypolicy.NewEnvoyL7RulesTranslator(logger, certificatemanager.NewMockSecretManagerInline()),
		idMgr,
		noopPolicyMetrics{},
	)

	wg := &sync.WaitGroup{}
	repo.GetSelectorCache().UpdateIdentities(identities, nil, wg)
	wg.Wait()
	// Separate from the peer selector cache above — ComputeSelectorPolicy
	// reads subject-matching (rule.EndpointSelector) state from here.
	repo.UpdateIdentities(identities, nil)

	repo.MustAddList(rules)

	engine := &verdictEngine{
		repo:       repo,
		identities: identity.IdentityMap{},
		cache:      map[identity.NumericIdentity]*policy.EndpointPolicy{},
		fqdn:       fqdnSelectorsOf(rules),
		cidr:       cidrPrefixesOf(rules),
	}
	for nid, lbls := range identities {
		engine.identities[nid] = lbls
	}
	return engine, nil
}

// addIdentities registers any newly-seen identities with the repository's
// selector caches (both the peer and subject ones — see newVerdictEngine's
// comment on why there are two). A new peer identity can change what any
// previously-distilled destination's policy allows (e.g. it might newly
// match a FromEndpoints selector), so the distill cache is invalidated
// whenever something new shows up, rather than risk a stale verdict.
func (e *verdictEngine) addIdentities(logger *slog.Logger, newIDs identity.IdentityMap) {
	added := identity.IdentityMap{}
	for nid, lbls := range newIDs {
		if _, known := e.identities[nid]; !known {
			added[nid] = lbls
			e.identities[nid] = lbls
		}
	}
	if len(added) == 0 {
		return
	}

	wg := &sync.WaitGroup{}
	e.repo.GetSelectorCache().UpdateIdentities(added, nil, wg)
	wg.Wait()
	e.repo.UpdateIdentities(added, nil)
	logger.Debug("registered new flow identities in verdict engine", "added", len(added), "totalKnown", len(e.identities))

	for nid, epp := range e.cache {
		epp.Detach(logger)
		delete(e.cache, nid)
	}
}

func (e *verdictEngine) distillFor(logger *slog.Logger, nid identity.NumericIdentity) (*policy.EndpointPolicy, error) {
	if epp, ok := e.cache[nid]; ok {
		return epp, nil
	}
	lbls, ok := e.identities[nid]
	if !ok {
		return nil, fmt.Errorf("identity %d not yet known to this engine", nid)
	}

	id := identity.NewIdentity(nid, lbls.Labels())
	sp, err := e.repo.ResolvePolicy(id)
	if err != nil {
		return nil, fmt.Errorf("resolving policy for identity %d: %w", nid, err)
	}
	// The agent always distills with real proxy ports; with none, Cilium
	// omits the MapState entry of every L7-ruled port (nothing to redirect
	// to) and isAllowed would read that traffic as default-deny. One
	// placeholder fallback port is what LookupRedirectPort accepts for any
	// listener, so those entries come back as allow + redirect instead.
	epp := sp.DistillPolicy(logger, verdictOwner{id: nid}, map[string]uint16{policy.FallbackRedirectID: 1})
	if epp == nil {
		return nil, fmt.Errorf("distilling policy for identity %d returned nil", nid)
	}
	epp.Ready()
	e.cache[nid] = epp
	return epp, nil
}

func (e *verdictEngine) close(logger *slog.Logger) {
	for _, epp := range e.cache {
		epp.Detach(logger)
	}
}
