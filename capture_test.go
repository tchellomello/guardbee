package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	observerpb "github.com/cilium/cilium/api/v1/observer"
	relaypb "github.com/cilium/cilium/api/v1/relay"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func flowResp(f *flowpb.Flow) *observerpb.GetFlowsResponse {
	return &observerpb.GetFlowsResponse{NodeName: "node-a", Time: f.GetTime(), ResponseTypes: &observerpb.GetFlowsResponse_Flow{Flow: f}}
}

func TestCaptureRoundTrip(t *testing.T) {
	for _, name := range []string{"c.flows.jsonl", "c.flows.jsonl.gz"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name)
			baseline := &baselinePolicies{CNPs: []ciliumv2.CiliumNetworkPolicy{{
				ObjectMeta: metav1.ObjectMeta{Name: "live", Namespace: "shop"},
			}}}
			w, err := createCapture(path, captureHeader{Namespace: "shop", Selector: "app=checkout", Start: genT0, PinnedCilium: pinnedCiliumVersion, Baseline: baseline})
			if err != nil {
				t.Fatal(err)
			}
			flows := labScenario()
			for _, f := range flows {
				if err := w.writeFlow(flowResp(f)); err != nil {
					t.Fatal(err)
				}
			}
			q := captureQuality{Flows: len(flows), LostEvents: map[string]uint64{"PERF_EVENT_RING_BUFFER": 3}}
			if err := w.close(captureTrailer{End: genT0.Add(time.Hour), Reason: "duration reached", Quality: q}); err != nil {
				t.Fatal(err)
			}
			if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
				t.Fatalf("capture mode %v, want 0600: it holds pod names and IPs", st.Mode().Perm())
			}
			if _, err := createCapture(path, captureHeader{}); err == nil {
				t.Fatal("an existing capture was overwritten")
			}

			c, err := readCapture(path)
			if err != nil {
				t.Fatal(err)
			}
			if len(c.flows) != len(flows) || c.header.Selector != "app=checkout" || c.header.Baseline.CNPs[0].Name != "live" || c.trailer.Reason != "duration reached" {
				t.Fatalf("round trip lost data: %d flows, header %+v, trailer %+v", len(c.flows), c.header, c.trailer)
			}
			if c.flows[2].GetDestination().GetNamespace() != "db" || c.flows[2].GetL4().GetTCP().GetDestinationPort() != 5432 {
				t.Fatalf("flow fields lost: %v", c.flows[2])
			}
			if p := c.problems(); len(p) != 1 || !strings.Contains(p[0], "lost 3 event(s)") {
				t.Fatalf("problems = %v", p)
			}
		})
	}
}

// A file "hubble observe -o jsonpb" wrote has no header or trailer; it
// reads, with its completeness unknown, and its LostEvents lines counted.
func TestCaptureReadsHubbleObserveOutput(t *testing.T) {
	in := `{"flow":{"time":"2026-12-07T10:00:00Z","verdict":"FORWARDED","source":{"identity":1001,"namespace":"shop","labels":["k8s:app=frontend"]},"destination":{"identity":1000,"namespace":"shop","labels":["k8s:app=checkout"]},"l4":{"TCP":{"destination_port":8080}},"some_future_field":1},"node_name":"n1","time":"2026-12-07T10:00:00Z"}
{"lost_events":{"source":"HUBBLE_RING_BUFFER","num_events_lost":"7"},"node_name":"n1"}
`
	c, err := decodeCapture(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.flows) != 1 || c.flows[0].GetL4().GetTCP().GetDestinationPort() != 8080 || c.lost["HUBBLE_RING_BUFFER"] != 7 {
		t.Fatalf("got %d flows, lost %v", len(c.flows), c.lost)
	}
	if p := c.problems(); len(p) != 1 || !strings.Contains(p[0], "completeness is unknown") {
		t.Fatalf("problems = %v", p)
	}
}

func TestCaptureWithoutTrailerWasCutShort(t *testing.T) {
	in := `{"kind":"guardbee-capture","version":1,"namespace":"shop","selector":"app=x","start":"2026-12-07T10:00:00Z","pinnedCilium":"1.20.4"}` + "\n"
	c, err := decodeCapture(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if p := c.problems(); len(p) != 1 || !strings.Contains(p[0], "cut short") {
		t.Fatalf("problems = %v", p)
	}
}

func TestCaptureRejectsMisplacedHeaderAndNewerVersion(t *testing.T) {
	flow := `{"flow":{"time":"2026-12-07T10:00:00Z"}}`
	header := `{"kind":"guardbee-capture","version":1}`
	if _, err := decodeCapture(strings.NewReader(flow + "\n" + header + "\n")); err == nil {
		t.Error("header after a flow accepted")
	}
	if _, err := decodeCapture(strings.NewReader(`{"kind":"guardbee-capture","version":99}` + "\n")); err == nil {
		t.Error("unknown format version accepted")
	}
	if _, err := decodeCapture(strings.NewReader("not json\n")); err == nil {
		t.Error("garbage accepted")
	}
}

// fakeRelay serves one scripted stream per GetFlows call.
type fakeRelay struct {
	observerpb.ObserverClient
	mu      sync.Mutex
	streams [][]*observerpb.GetFlowsResponse
	ends    []error // how each stream ends; nil blocks until ctx is done
	reqs    []*observerpb.GetFlowsRequest
}

func (r *fakeRelay) GetFlows(ctx context.Context, req *observerpb.GetFlowsRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[observerpb.GetFlowsResponse], error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := len(r.reqs)
	r.reqs = append(r.reqs, req)
	if i >= len(r.streams) {
		return &fakeStream{ctx: ctx}, nil
	}
	return &fakeStream{ctx: ctx, resps: r.streams[i], end: r.ends[i]}, nil
}

type fakeStream struct {
	grpc.ClientStream
	ctx   context.Context
	resps []*observerpb.GetFlowsResponse
	end   error
}

func (s *fakeStream) Recv() (*observerpb.GetFlowsResponse, error) {
	if len(s.resps) > 0 {
		r := s.resps[0]
		s.resps = s.resps[1:]
		return r, nil
	}
	if s.end != nil {
		return nil, s.end
	}
	<-s.ctx.Done()
	return nil, s.ctx.Err()
}

func (s *fakeStream) Header() (metadata.MD, error) { return nil, nil }

func TestRecordFlowsReconnectsAndAccounts(t *testing.T) {
	recordBackoff = time.Millisecond
	t.Cleanup(func() { recordBackoff = time.Second })

	f := labScenario()
	a, b, c := flowResp(f[0]), flowResp(f[6]), flowResp(f[12])
	relay := &fakeRelay{
		streams: [][]*observerpb.GetFlowsResponse{
			{a, b},
			{
				b, // replayed by the overlap: must not be written twice
				c,
				{ResponseTypes: &observerpb.GetFlowsResponse_LostEvents{LostEvents: &flowpb.LostEvent{Source: flowpb.LostEventSource_HUBBLE_RING_BUFFER, NumEventsLost: 4}}},
				{ResponseTypes: &observerpb.GetFlowsResponse_NodeStatus{NodeStatus: &relaypb.NodeStatusEvent{StateChange: relaypb.NodeState_NODE_UNAVAILABLE, NodeNames: []string{"node-b"}}}},
			},
		},
		ends: []error{errors.New("port-forward closed"), nil},
	}
	ctx, cancel := context.WithCancel(context.Background())
	var written []*observerpb.GetFlowsResponse
	q := captureQuality{}
	done := make(chan error)
	go func() {
		done <- recordFlows(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), func(context.Context) (observerpb.ObserverClient, func(), error) {
			return relay, func() {}, nil
		}, recordOptions{}, func(r *observerpb.GetFlowsResponse) error {
			written = append(written, r)
			if len(written) == 3 {
				go cancel()
			}
			return nil
		}, &q)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("recordFlows did not stop")
	}

	if len(written) != 3 || q.Flows != 3 {
		t.Fatalf("wrote %d flows (q.Flows %d), want 3 with the overlap deduplicated", len(written), q.Flows)
	}
	if len(relay.reqs) < 2 || relay.reqs[0].Since != nil {
		t.Fatalf("first request should start at now: %v", relay.reqs)
	}
	wantSince := b.GetFlow().GetTime().AsTime().Add(-resumeOverlap)
	if got := relay.reqs[1].GetSince().AsTime(); !got.Equal(wantSince) || !relay.reqs[1].Follow {
		t.Fatalf("reconnect resumed from %v, want %v", got, wantSince)
	}
	if len(q.Gaps) != 1 || q.Gaps[0].Cause != "port-forward closed" || q.Gaps[0].To.Before(q.Gaps[0].From) {
		t.Fatalf("gaps = %+v", q.Gaps)
	}
	if q.LostEvents["HUBBLE_RING_BUFFER"] != 4 || len(q.UnavailableNodes) != 1 || q.UnavailableNodes[0] != "node-b" {
		t.Fatalf("quality = %+v", q)
	}
}

func TestRecordFlowsFailsWhenItNeverConnects(t *testing.T) {
	err := recordFlows(context.Background(), slog.Default(), func(context.Context) (observerpb.ObserverClient, func(), error) {
		return nil, nil, errors.New("no hubble-relay pod")
	}, recordOptions{}, func(*observerpb.GetFlowsResponse) error { return nil }, &captureQuality{})
	if err == nil || !strings.Contains(err.Error(), "no hubble-relay pod") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseSince(t *testing.T) {
	if got, err := parseSince("10m"); err != nil || time.Since(got) < 9*time.Minute {
		t.Fatalf("10m -> %v, %v", got, err)
	}
	if got, err := parseSince("2026-12-07T10:00:00Z"); err != nil || !got.Equal(genT0) {
		t.Fatalf("RFC3339 -> %v, %v", got, err)
	}
	if _, err := parseSince("yesterday"); err == nil {
		t.Fatal("invalid --since accepted")
	}
}

// verdict --flows-file judges a capture offline against the policies in
// its own snapshot (here: none), so the kubeconfig is never read. The
// candidate is the generated policy with the host rule swapped out: the 12
// kubelet probes newly drop, and so does the flow to port 9999, which the
// engine judges on policy alone (it is allowed with no policy at all).
func TestVerdictFromCaptureUsesSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.jsonl")
	w, err := createCapture(path, captureHeader{Namespace: "shop", Selector: "app=checkout", Start: genT0, Baseline: &baselinePolicies{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range labScenario() {
		if err := w.writeFlow(flowResp(f)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.close(captureTrailer{End: genT0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	res := mustGenerate(t, labScenario(), genOpts(t, "app=checkout"))
	candidate := strings.Replace(res.YAML, "    - fromEntities:\n        - \"host\"\n", "    - fromEntities:\n        - \"health\"\n", 1)
	docs, _, err := parseCandidateDocs(slog.Default(), []byte(candidate), "shop", false)
	if err != nil {
		t.Fatal(err)
	}
	runs, err := judgeCaptureGroups(slog.Default(), []string{path}, "/nonexistent/kubeconfig", "shop", false, false, groupCandidates(docs, []string{"gen.yaml"}, false), true, false, false, 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if runs[0].comp.counts.newlyDropped != 13 || runs[0].code != exitVerdictDropped {
		t.Fatalf("want the 12 probe flows and the port-9999 flow NEWLY_DROPPED, got %+v code %d", runs[0].comp.counts, runs[0].code)
	}
}
