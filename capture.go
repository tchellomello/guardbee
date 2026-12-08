package main

// A capture is recorded traffic kept as a local file, so "generate" can
// work from a window longer than Hubble's ring buffer holds and give the
// same answer later, offline. This bends "no persisted flow store" only as
// far as a file the user asked for, at a path the user named: nothing is
// stored anywhere else.
//
// Format: JSON lines, gzip when the name ends in .gz (sniffed on read).
//   - first line: captureHeader (what was recorded, and the CNP/CCNP set in
//     force at the start, so the self-check judges against the policy the
//     traffic actually ran under, not whatever is live when it is read);
//   - then one Hubble GetFlowsResponse per line, protojson — the same lines
//     `hubble observe -o jsonpb` prints, so a header-less hubble capture
//     reads too;
//   - last line: captureTrailer (how complete the recording is). A capture
//     without one was cut short (the recorder was killed), and says so.
//
// Captures hold IPs, pod names, and once L7 lands, DNS names and URLs:
// written 0600 and never over an existing file.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	observerpb "github.com/cilium/cilium/api/v1/observer"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	captureHeaderKind  = "guardbee-capture"
	captureTrailerKind = "guardbee-capture-end"
	captureVersion     = 1
)

type captureHeader struct {
	Kind      string    `json:"kind"`
	Version   int       `json:"version"`
	Namespace string    `json:"namespace"`
	Selector  string    `json:"selector"`
	Start     time.Time `json:"start"`
	// PinnedCilium is the engine this binary embeds, ClusterCilium what the
	// cluster's agents reported (empty when undetected): a capture judged by
	// a later GuardBee should still say what it was recorded against.
	PinnedCilium  string            `json:"pinnedCilium"`
	ClusterCilium string            `json:"clusterCilium,omitempty"`
	Baseline      *baselinePolicies `json:"baseline,omitempty"`
	// HTTPNotJudged is newHTTPGate's answer when recording started: why
	// recorded URLs can't be trusted for path rules ("" when they can).
	// nil in a capture from before it was recorded: unknown, so no path
	// rules are generated from it.
	HTTPNotJudged *string `json:"httpNotJudged,omitempty"`
}

// httpOff is why this capture's HTTP requests can't become rules or be
// judged; "" when they can.
func (c *capture) httpOff() string {
	if c.header == nil || c.header.HTTPNotJudged == nil {
		return "the capture does not say whether Hubble redacted URL queries while recording (record it again with this version)"
	}
	return *c.header.HTTPNotJudged
}

type captureTrailer struct {
	Kind    string         `json:"kind"`
	End     time.Time      `json:"end"`
	Reason  string         `json:"reason"`
	Quality captureQuality `json:"quality"`
}

// captureQuality is everything that says a capture may be missing traffic
// that really happened. Any of it means the generated policy can miss an
// edge that the self-check cannot notice (a flow that was never recorded is
// never judged), so "generate" refuses an incomplete capture unless told to
// accept it.
type captureQuality struct {
	Flows int `json:"flows"`
	// LostEvents counts Hubble LostEvents by source (perf ring, observer
	// queue, ring buffer, …): events dropped before any filter ran, so some
	// may have been this workload's.
	LostEvents map[string]uint64 `json:"lostEvents,omitempty"`
	// UnavailableNodes are nodes hubble-relay reported as not connected at
	// any point: their flows for that time are missing.
	UnavailableNodes []string `json:"unavailableNodes,omitempty"`
	// Gaps are stretches where the recorder had no stream (a dropped
	// port-forward, a relay restart). The recorder resumes from a few
	// seconds before the last flow it saw, so a gap only loses what Hubble's
	// ring no longer held at reconnect — but it cannot tell how much that was.
	Gaps []captureGap `json:"gaps,omitempty"`
}

type captureGap struct {
	From  time.Time `json:"from"`
	To    time.Time `json:"to"`
	Cause string    `json:"cause"`
}

func (q captureQuality) lostTotal() uint64 {
	var n uint64
	for _, v := range q.LostEvents {
		n += v
	}
	return n
}

// captureWriter appends flows to a capture file. Not safe for concurrent use.
type captureWriter struct {
	f    *os.File
	gz   *gzip.Writer
	w    *bufio.Writer
	path string
}

func createCapture(path string, h captureHeader) (*captureWriter, error) {
	// O_EXCL: a capture is evidence a policy was built from; silently
	// replacing an earlier one would make that policy unreproducible.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("creating capture: %w", err)
	}
	c := &captureWriter{f: f, path: path}
	var out io.Writer = f
	if strings.HasSuffix(path, ".gz") {
		c.gz = gzip.NewWriter(f)
		out = c.gz
	}
	c.w = bufio.NewWriterSize(out, 1<<16)
	h.Kind, h.Version = captureHeaderKind, captureVersion
	if err := c.writeJSON(h); err != nil {
		c.f.Close()
		return nil, err
	}
	return c, nil
}

func (c *captureWriter) writeJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.writeLine(b)
}

func (c *captureWriter) writeLine(b []byte) error {
	if _, err := c.w.Write(b); err != nil {
		return fmt.Errorf("writing capture: %w", err)
	}
	return c.w.WriteByte('\n')
}

func (c *captureWriter) writeFlow(resp *observerpb.GetFlowsResponse) error {
	b, err := protojson.Marshal(resp)
	if err != nil {
		return fmt.Errorf("encoding flow: %w", err)
	}
	// protojson may emit insignificant spaces, never newlines; compact
	// anyway so one line is always one record.
	var buf bytes.Buffer
	if err := json.Compact(&buf, b); err != nil {
		return err
	}
	return c.writeLine(buf.Bytes())
}

// close writes the trailer and flushes everything to disk.
func (c *captureWriter) close(t captureTrailer) error {
	t.Kind = captureTrailerKind
	errs := []error{c.writeJSON(t), c.w.Flush()}
	if c.gz != nil {
		errs = append(errs, c.gz.Close())
	}
	errs = append(errs, c.f.Sync(), c.f.Close())
	return errors.Join(errs...)
}

// capture is a capture file as read back.
type capture struct {
	header  *captureHeader  // nil for a header-less (hubble observe) file
	trailer *captureTrailer // nil when the recording was cut short
	flows   []*flowpb.Flow
	// lost counts LostEvents lines (hubble observe writes them too) when
	// there is no trailer to say so.
	lost map[string]uint64
}

// problems says why traffic may be missing from the capture, one reason
// per entry; none means nothing says so. A header-less file has no quality record at all;
// that is said too, but is not an incompleteness the reader can act on.
func (c *capture) problems() []string {
	var out []string
	if c.header == nil {
		return []string{"capture has no GuardBee header (e.g. hubble observe output): its completeness is unknown"}
	}
	if c.trailer == nil {
		out = append(out, "recording was cut short (no end record): the capture's last moments may be missing")
		if n := sumCounts(c.lost); n > 0 {
			out = append(out, fmt.Sprintf("Hubble lost %d event(s) during recording", n))
		}
		return out
	}
	q := c.trailer.Quality
	if n := q.lostTotal(); n > 0 {
		var srcs []string
		for k, v := range q.LostEvents {
			srcs = append(srcs, fmt.Sprintf("%s %d", k, v))
		}
		sort.Strings(srcs)
		out = append(out, fmt.Sprintf("Hubble lost %d event(s) during recording (%s); some may have been this workload's", n, strings.Join(srcs, ", ")))
	}
	if len(q.UnavailableNodes) > 0 {
		out = append(out, "hubble-relay reported node(s) unavailable during recording, so their flows are missing: "+strings.Join(q.UnavailableNodes, ", "))
	}
	for _, g := range q.Gaps {
		out = append(out, fmt.Sprintf("no stream from %s to %s (%s)", g.From.Format(time.RFC3339), g.To.Format(time.RFC3339), g.Cause))
	}
	return out
}

func sumCounts(m map[string]uint64) uint64 {
	var n uint64
	for _, v := range m {
		n += v
	}
	return n
}

// readCapture reads a capture file written by "record", or plain
// `hubble observe -o jsonpb` output.
func readCapture(path string) (*capture, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c, err := decodeCapture(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func decodeCapture(r io.Reader) (*capture, error) {
	br := bufio.NewReaderSize(r, 1<<16)
	if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		br = bufio.NewReaderSize(gz, 1<<16)
	}
	c := &capture{lost: map[string]uint64{}}
	unmarshal := protojson.UnmarshalOptions{DiscardUnknown: true}
	for lineNo := 1; ; lineNo++ {
		line, err := br.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			if err := c.decodeLine(line, lineNo, unmarshal); err != nil {
				return nil, err
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *capture) decodeLine(line []byte, lineNo int, unmarshal protojson.UnmarshalOptions) error {
	var kind struct {
		Kind string `json:"kind"`
	}
	_ = json.Unmarshal(line, &kind)
	switch kind.Kind {
	case captureHeaderKind:
		if lineNo != 1 {
			return fmt.Errorf("line %d: capture header must be the first line", lineNo)
		}
		var h captureHeader
		if err := json.Unmarshal(line, &h); err != nil {
			return fmt.Errorf("line %d: %w", lineNo, err)
		}
		if h.Version != captureVersion {
			return fmt.Errorf("capture format version %d, this GuardBee reads %d", h.Version, captureVersion)
		}
		c.header = &h
		return nil
	case captureTrailerKind:
		var t captureTrailer
		if err := json.Unmarshal(line, &t); err != nil {
			return fmt.Errorf("line %d: %w", lineNo, err)
		}
		c.trailer = &t
		return nil
	}
	var resp observerpb.GetFlowsResponse
	if err := unmarshal.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("line %d: not a Hubble flow record: %w", lineNo, err)
	}
	if f := resp.GetFlow(); f != nil {
		c.flows = append(c.flows, f)
	}
	if l := resp.GetLostEvents(); l != nil {
		c.lost[l.GetSource().String()] += l.GetNumEventsLost()
	}
	return nil
}

// readCaptures merges several capture files into one flow list in time
// order. Every file's quality problems are kept, prefixed by its path. The
// baseline snapshot is the first file's (the one recorded earliest is the
// policy the generated one has to coexist with longest); different
// snapshots across files are reported, not merged.
func readCaptures(paths []string) (*capture, []string, error) {
	merged := &capture{lost: map[string]uint64{}}
	var problems []string
	type loaded struct {
		path string
		c    *capture
	}
	var all []loaded
	for _, p := range paths {
		c, err := readCapture(p)
		if err != nil {
			return nil, nil, err
		}
		all = append(all, loaded{p, c})
	}
	sort.SliceStable(all, func(i, j int) bool {
		return captureStart(all[i].c).Before(captureStart(all[j].c))
	})
	for i, l := range all {
		for _, p := range l.c.problems() {
			problems = append(problems, l.path+": "+p)
		}
		if i == 0 {
			merged.header, merged.trailer = l.c.header, l.c.trailer
		} else if merged.header != nil && l.c.header != nil {
			a, _ := json.Marshal(merged.header.Baseline)
			b, _ := json.Marshal(l.c.header.Baseline)
			if !bytes.Equal(a, b) {
				problems = append(problems, l.path+": live policies changed between captures; judging against the earliest capture's snapshot")
			}
		}
		merged.flows = append(merged.flows, l.c.flows...)
	}
	sort.SliceStable(merged.flows, func(i, j int) bool {
		return merged.flows[i].GetTime().AsTime().Before(merged.flows[j].GetTime().AsTime())
	})
	return merged, problems, nil
}

func captureStart(c *capture) time.Time {
	if c.header != nil {
		return c.header.Start
	}
	if len(c.flows) > 0 {
		return c.flows[0].GetTime().AsTime()
	}
	return time.Time{}
}
