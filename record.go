package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	observerpb "github.com/cilium/cilium/api/v1/observer"
	relaypb "github.com/cilium/cilium/api/v1/relay"
	ciliumclient "github.com/cilium/cilium/pkg/k8s/client/clientset/versioned"
	"github.com/spf13/pflag"
	"google.golang.org/protobuf/types/known/timestamppb"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// subjectSelector is the workload a capture is about and a policy is
// generated for: a namespace plus a Kubernetes label selector, typed the way
// kubectl -l takes it ("app=checkout", "tier in (web,api)"). It becomes the
// generated CNP's endpointSelector as written; which pods it selects is
// decided by Cilium's engine (generate.go's subjectMatcher), never by
// matching labels here.
type subjectSelector struct {
	namespace string
	raw       string
	ls        *metav1.LabelSelector
}

func parseSubjectSelector(namespace, raw string) (*subjectSelector, error) {
	if namespace == "" {
		return nil, fmt.Errorf("--namespace is required: a generated CiliumNetworkPolicy lives in one namespace")
	}
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("--selector is required (e.g. app=checkout): an empty selector would select every pod in %s", namespace)
	}
	ls, err := metav1.ParseToLabelSelector(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid --selector %q: %v", raw, err)
	}
	return &subjectSelector{namespace: namespace, raw: raw, ls: ls}, nil
}

// hubbleWhitelist narrows the recording inside Hubble: flows touching the
// namespace, and when the selector is plain key=value terms, only flows
// whose source or destination carries all of them — Hubble's label filter
// takes Cilium's source-prefixed form ("k8s:app=checkout", comma = AND).
// Set-based selectors fall back to the namespace alone; subjectMatcher
// decides selection either way, this only keeps the file small.
func (s *subjectSelector) hubbleWhitelist() ([]*flowpb.FlowFilter, error) {
	if len(s.ls.MatchExpressions) > 0 || len(s.ls.MatchLabels) == 0 {
		return flowWhitelist(s.namespace, flowFilter{})
	}
	keys := make([]string, 0, len(s.ls.MatchLabels))
	for k := range s.ls.MatchLabels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	terms := make([]string, 0, len(keys))
	for _, k := range keys {
		terms = append(terms, "k8s:"+k+"="+s.ls.MatchLabels[k])
	}
	sel := strings.Join(terms, ",")
	ns := []string{s.namespace + "/"}
	return []*flowpb.FlowFilter{
		{SourcePod: ns, SourceLabel: []string{sel}},
		{DestinationPod: ns, DestinationLabel: []string{sel}},
	}, nil
}

// recordOptions configures one recording. A zero since starts at the
// moment the stream opens; otherwise Hubble replays what its ring still
// holds from since onward first (a best-effort backlog, never guaranteed).
type recordOptions struct {
	whitelist []*flowpb.FlowFilter
	since     time.Time
}

// resumeOverlap is how far before the last recorded flow a reconnect
// resumes from. hubble-relay merges every node's stream, so the newest flow
// seen is not proof that slower nodes had delivered everything older; the
// overlap is deduplicated by flow UUID.
const resumeOverlap = 10 * time.Second

// recordFlows follows Hubble until ctx ends, handing every new flow to
// write, and keeps going across broken streams: a port-forward through the
// apiserver does not survive hours (kubelet streaming idle timeouts, relay
// restarts), so a long recording reconnects and resumes from just before
// its last flow, recording each outage as a gap. LostEvents and node
// availability go into q, because a flow Hubble never delivered is a rule
// the generator cannot know is needed. Returns nil when ctx ends; only a
// failure to write is fatal.
func recordFlows(ctx context.Context, logger *slog.Logger, dial func(context.Context) (observerpb.ObserverClient, func(), error), opts recordOptions, write func(*observerpb.GetFlowsResponse) error, q *captureQuality) error {
	r := &recorder{
		logger: logger, dial: dial, opts: opts, write: write, q: q,
		seen: map[string]time.Time{}, unavailable: map[string]bool{},
	}
	if q.LostEvents == nil {
		q.LostEvents = map[string]uint64{}
	}
	resume := opts.since
	backoff := recordBackoff
	var gap *captureGap
	defer func() { q.UnavailableNodes = sortedKeys(r.unavailable) }()
	for {
		connected, err := r.once(ctx, resume, func() {
			if gap != nil {
				gap.To = time.Now().UTC()
				q.Gaps = append(q.Gaps, *gap)
				gap = nil
			}
			backoff = recordBackoff
		})
		if errors.Is(err, errWriteCapture) {
			return err
		}
		if ctx.Err() != nil {
			if gap != nil {
				gap.To = time.Now().UTC()
				q.Gaps = append(q.Gaps, *gap)
			}
			return nil
		}
		if gap == nil {
			from := time.Now().UTC()
			if !connected && r.lastFlow.IsZero() && resume.IsZero() {
				// Never got a stream at all: nothing recorded yet, so this is a
				// failure to start, not a gap in a recording.
				return fmt.Errorf("connecting to hubble-relay: %w", err)
			}
			gap = &captureGap{From: from, Cause: err.Error()}
		}
		logger.Warn("hubble stream lost; reconnecting", "error", err, "retryIn", backoff)
		select {
		case <-ctx.Done():
			gap.To = time.Now().UTC()
			q.Gaps = append(q.Gaps, *gap)
			return nil
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
		switch {
		case !r.lastFlow.IsZero():
			resume = r.lastFlow.Add(-resumeOverlap)
		case resume.IsZero():
			resume = gap.From.Add(-resumeOverlap)
		}
	}
}

var errWriteCapture = errors.New("writing capture")

// recordBackoff is the first reconnect delay, doubling to 30s. A variable
// so tests don't sleep.
var recordBackoff = time.Second

type recorder struct {
	logger      *slog.Logger
	dial        func(context.Context) (observerpb.ObserverClient, func(), error)
	opts        recordOptions
	write       func(*observerpb.GetFlowsResponse) error
	q           *captureQuality
	seen        map[string]time.Time
	lastFlow    time.Time
	unavailable map[string]bool
}

// once runs one stream until it breaks or ctx ends. onConnected fires once
// the stream is open; connected says whether it ever was.
func (r *recorder) once(ctx context.Context, since time.Time, onConnected func()) (connected bool, err error) {
	client, closeFn, err := r.dial(ctx)
	if err != nil {
		return false, err
	}
	defer closeFn()
	req := &observerpb.GetFlowsRequest{Follow: true, Whitelist: r.opts.whitelist}
	if !since.IsZero() {
		req.Since = timestamppb.New(since)
	}
	stream, err := client.GetFlows(ctx, req)
	if err != nil {
		return false, err
	}
	onConnected()
	for {
		resp, err := stream.Recv()
		if err != nil {
			if err == io.EOF {
				err = errors.New("hubble-relay ended the stream")
			}
			return true, err
		}
		switch {
		case resp.GetFlow() != nil:
			if err := r.flow(resp); err != nil {
				return true, err
			}
		case resp.GetLostEvents() != nil:
			l := resp.GetLostEvents()
			r.q.LostEvents[l.GetSource().String()] += l.GetNumEventsLost()
		case resp.GetNodeStatus() != nil:
			st := resp.GetNodeStatus()
			if st.GetStateChange() != relaypb.NodeState_NODE_CONNECTED {
				for _, n := range st.GetNodeNames() {
					r.unavailable[n] = true
				}
				r.logger.Warn("hubble-relay reports node(s) unavailable", "state", st.GetStateChange(), "nodes", st.GetNodeNames())
			}
		}
	}
}

func (r *recorder) flow(resp *observerpb.GetFlowsResponse) error {
	f := resp.GetFlow()
	t := f.GetTime().AsTime()
	key := flowKey(resp)
	if _, dup := r.seen[key]; dup {
		return nil
	}
	r.seen[key] = t
	if t.After(r.lastFlow) {
		r.lastFlow = t
	}
	// Keys only need to outlive the overlap a reconnect replays.
	if len(r.seen) > 4096 {
		cutoff := r.lastFlow.Add(-6 * resumeOverlap)
		for k, ts := range r.seen {
			if ts.Before(cutoff) {
				delete(r.seen, k)
			}
		}
	}
	if err := r.write(resp); err != nil {
		return fmt.Errorf("%w: %v", errWriteCapture, err)
	}
	r.q.Flows++
	return nil
}

// flowKey identifies a flow across a reconnect's overlap: Hubble's UUID
// when the agent sets one, otherwise the fields that make two events
// different in practice.
func flowKey(resp *observerpb.GetFlowsResponse) string {
	f := resp.GetFlow()
	if u := f.GetUuid(); u != "" {
		return u
	}
	return fmt.Sprintf("%s|%s|%d|%d|%d|%s|%s|%d",
		resp.GetNodeName(), f.GetTime().AsTime().Format(time.RFC3339Nano),
		f.GetSource().GetIdentity(), f.GetDestination().GetIdentity(),
		f.GetEventType().GetType(), f.GetIP().GetSource(), l4String(f.GetL4()), f.GetTraceObservationPoint())
}

// recordCapture writes one capture file: header (with the live baseline
// snapshot), every flow recordFlows delivers until ctx ends, then the
// trailer. Shared by "record", live "generate" and the UI's live session.
// progress, when set, is called after every flow with the running count.
func recordCapture(ctx context.Context, logger *slog.Logger, core kubernetes.Interface, cilium ciliumclient.Interface, cfg *rest.Config, path string, subject *subjectSelector, since time.Time, progress func(int)) (*captureTrailer, error) {
	whitelist, err := subject.hubbleWhitelist()
	if err != nil {
		return nil, err
	}
	baseline, err := fetchBaselinePolicies(ctx, cilium, subject.namespace)
	if err != nil {
		return nil, fmt.Errorf("snapshotting live policies: %w", err)
	}
	h := captureHeader{
		Namespace:    subject.namespace,
		Selector:     subject.raw,
		Start:        time.Now().UTC(),
		PinnedCilium: pinnedCiliumVersion,
		Baseline:     baseline,
	}
	if !since.IsZero() {
		h.Start = since.UTC()
	}
	if v := detectClusterCiliumVersion(ctx, core, cfg); v.detected != "" {
		h.ClusterCilium = v.detected
	}
	if f, err := readIPFamilies(ctx, core); err == nil {
		h.IPFamilies = &f
	}
	w, err := createCapture(path, h)
	if err != nil {
		return nil, err
	}
	q := captureQuality{}
	dial := func(ctx context.Context) (observerpb.ObserverClient, func(), error) {
		return dialHubbleContext(ctx, core, cfg)
	}
	recErr := recordFlows(ctx, logger, dial, recordOptions{whitelist: whitelist, since: since}, func(resp *observerpb.GetFlowsResponse) error {
		if err := w.writeFlow(resp); err != nil {
			return err
		}
		if progress != nil {
			progress(q.Flows + 1)
		}
		return nil
	}, &q)
	reason := "stopped"
	if recErr != nil {
		reason = "failed: " + recErr.Error()
	} else if errors.Is(context.Cause(ctx), errRecordDeadline) {
		reason = "duration reached"
	}
	t := captureTrailer{End: time.Now().UTC(), Reason: reason, Quality: q}
	if err := w.close(t); err != nil {
		return nil, err
	}
	if recErr != nil {
		return &t, recErr
	}
	return &t, nil
}

// errRecordDeadline is the context cause when --duration/--until ended a
// recording, as opposed to Ctrl+C.
var errRecordDeadline = errors.New("recording window ended")

// recordContext ends at the first of Ctrl+C, duration (when > 0) or until
// (when set).
func recordContext(duration time.Duration, until time.Time) (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	deadline := time.Time{}
	if duration > 0 {
		deadline = time.Now().Add(duration)
	}
	if !until.IsZero() && (deadline.IsZero() || until.Before(deadline)) {
		deadline = until
	}
	if deadline.IsZero() {
		return ctx, stop
	}
	ctx, cancel := context.WithDeadlineCause(ctx, deadline, errRecordDeadline)
	return ctx, func() { cancel(); stop() }
}

// parseSince takes hubble observe's --since forms: a duration back from now
// ("10m") or an RFC3339 time.
func parseSince(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		return time.Now().Add(-d), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid --since %q: want a duration (10m) or RFC3339 time", s)
	}
	return t, nil
}

func runRecord(args []string) {
	fs := pflag.NewFlagSet("record", pflag.ExitOnError)
	flags := registerCommonFlags(fs)
	registerHubbleAddrFlag(fs)
	var selector, out, sinceRaw, untilRaw string
	var duration time.Duration
	fs.StringVar(&selector, "selector", "", `label selector of the workload to record, as kubectl -l takes it (e.g. "app=checkout")`)
	fs.StringVarP(&out, "output", "o", "", "capture file to write (.gz compresses); must not exist")
	fs.DurationVar(&duration, "duration", 0, "stop after this long (e.g. 2h); default: until --until or Ctrl+C")
	fs.StringVar(&untilRaw, "until", "", "stop at this RFC3339 time")
	fs.StringVar(&sinceRaw, "since", "", "also take what Hubble's buffer still holds from this far back (duration like 10m, or RFC3339); best effort")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: %[1]s record -n <namespace> --selector <labels> -o <file> [--duration D | --until T] [--since S]

Records the real traffic of one workload to a local capture file, for
"%[1]s generate --flows-file" and "%[1]s verdict --flows-file". The file
holds every flow to or from the selected pods, the CiliumNetworkPolicies in
force when recording started, and a record of anything that may be missing
(Hubble lost events, unavailable nodes, reconnect gaps).

A dropped Hubble connection is re-established and resumed automatically;
the gap is recorded. Ctrl+C stops cleanly. The file is written 0600 and
holds pod names and IPs: treat it like logs.

Flags:
`, binName)
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n  %[1]s record -n shop --selector app=checkout --duration 2h -o checkout.flows.jsonl.gz\n  %[1]s record -n shop --selector app=checkout --since 15m --duration 1h -o checkout.flows.jsonl.gz\n", binName)
	}
	_ = fs.Parse(args)
	mustApplyConfig(fs)
	checkHubbleAddr("record")
	fail := func(err error) {
		fmt.Fprintf(os.Stderr, "%s record: %v\n", binName, err)
		os.Exit(1)
	}
	subject, err := parseSubjectSelector(flags.resolveNamespace(), selector)
	if err != nil {
		fail(err)
	}
	if out == "" {
		fail(errors.New("-o/--output is required"))
	}
	since, err := parseSince(sinceRaw)
	if err != nil {
		fail(err)
	}
	var until time.Time
	if untilRaw != "" {
		if until, err = time.Parse(time.RFC3339, untilRaw); err != nil {
			fail(fmt.Errorf("invalid --until %q: want RFC3339", untilRaw))
		}
	}
	core, cilium, cfg, err := newClientsets(flags.kubeconfig)
	if err != nil {
		fail(fmt.Errorf("building clients: %v", err))
	}
	warnOnVersionSkew(core, cfg)

	ctx, cancel := recordContext(duration, until)
	defer cancel()
	fmt.Fprintf(os.Stderr, "Recording %s in %s to %s — Ctrl+C to stop.\n", selector, subject.namespace, out)
	trailer, err := recordCapture(ctx, slog.Default(), core, cilium, cfg, out, subject, since, progressPrinter())
	if err != nil {
		fail(err)
	}
	printRecordSummary(os.Stderr, out, trailer)
}

// progressPrinter reports the running flow count on stderr at most every
// few seconds, so a long recording visibly lives.
func progressPrinter() func(int) {
	last := time.Time{}
	return func(n int) {
		if time.Since(last) < 5*time.Second {
			return
		}
		last = time.Now()
		fmt.Fprintf(os.Stderr, "  %d flows recorded\n", n)
	}
}

func printRecordSummary(w io.Writer, path string, t *captureTrailer) {
	fmt.Fprintf(w, "\nRecorded %d flows to %s (%s).\n", t.Quality.Flows, path, t.Reason)
	c := &capture{header: &captureHeader{}, trailer: t}
	for _, p := range c.problems() {
		fmt.Fprintln(w, colorize(ansiYellow, "warning: "+p))
	}
}
