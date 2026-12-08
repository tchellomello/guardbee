package main

// The UI's Generate tab: the same record → capture → generateFromCapture
// path the CLI takes, over HTTP. Every capture the tab works with, uploaded
// or recorded live, is kept server-side as a file in a private temp
// directory under a random ID, so regenerating with different exclusions
// re-reads exactly the same flows, and the browser can download the file
// to reuse with the CLI. Live sessions are capped (maxLiveRecord): long
// recordings belong in "guardbee record", not a browser tab.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/cilium/cilium/pkg/policy/api"
)

const (
	maxLiveRecord     = 15 * time.Minute
	captureUploadMax  = 64 << 20
	maxStoredCaptures = 8
)

// captureStore holds the server's captures, oldest evicted first. The
// directory is 0700 and each file 0600 (createCapture), since captures hold
// pod names and IPs.
type captureStore struct {
	mu    sync.Mutex
	dir   string
	order []string
	meta  map[string]captureMeta
}

type captureMeta struct {
	ID        string    `json:"id"`
	Namespace string    `json:"namespace"`
	Selector  string    `json:"selector"`
	Flows     int       `json:"flows"`
	Start     time.Time `json:"start"`
	Problems  []string  `json:"problems"`
	Name      string    `json:"name"` // download file name
}

func newCaptureStore() (*captureStore, error) {
	dir, err := os.MkdirTemp("", binName+"-captures-")
	if err != nil {
		return nil, err
	}
	return &captureStore{dir: dir, meta: map[string]captureMeta{}}, nil
}

func newCaptureID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (c *captureStore) path(id string) string { return filepath.Join(c.dir, id+".flows.jsonl.gz") }

// add registers a finished capture file, evicting the oldest past the cap.
func (c *captureStore) add(m captureMeta) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.meta[m.ID] = m
	c.order = append(c.order, m.ID)
	for len(c.order) > maxStoredCaptures {
		old := c.order[0]
		c.order = c.order[1:]
		delete(c.meta, old)
		_ = os.Remove(c.path(old))
	}
}

func (c *captureStore) get(id string) (captureMeta, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m, ok := c.meta[id]
	return m, ok
}

// captures lazily creates the store, so a server that never generates
// never creates a temp directory.
func (s *uiServer) captures() (*captureStore, error) {
	s.captureMu.Lock()
	defer s.captureMu.Unlock()
	if s.captureStore == nil {
		cs, err := newCaptureStore()
		if err != nil {
			return nil, err
		}
		s.captureStore = cs
	}
	return s.captureStore, nil
}

// removeCaptures deletes every stored capture, for shutdown.
func (s *uiServer) removeCaptures() {
	s.captureMu.Lock()
	defer s.captureMu.Unlock()
	if s.captureStore != nil {
		_ = os.RemoveAll(s.captureStore.dir)
	}
}

func metaFor(id string, c *capture, problems []string) captureMeta {
	m := captureMeta{ID: id, Flows: len(c.flows), Problems: problems}
	if m.Problems == nil {
		m.Problems = []string{}
	}
	if c.header != nil {
		m.Namespace, m.Selector, m.Start = c.header.Namespace, c.header.Selector, c.header.Start
	}
	ns := m.Namespace
	if ns == "" {
		ns = "capture"
	}
	m.Name = fmt.Sprintf("%s-%s.flows.jsonl.gz", ns, time.Now().UTC().Format("20060102T150405Z"))
	return m
}

// handleCaptureUpload backs POST /api/generate/capture: the raw bytes of a
// capture file ("record" output, gzip or not, or hubble observe -o jsonpb).
// The bytes are kept as sent, once they decode, so the download is the
// file that was uploaded.
func (s *uiServer) handleCaptureUpload(w http.ResponseWriter, r *http.Request) {
	store, err := s.captures()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, captureUploadMax))
	if err != nil {
		http.Error(w, fmt.Sprintf("capture too large (max %d MiB): %v", captureUploadMax>>20, err), http.StatusRequestEntityTooLarge)
		return
	}
	id := newCaptureID()
	path := store.path(id)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	c, err := readCapture(path)
	if err != nil {
		_ = os.Remove(path)
		http.Error(w, "not a capture file: "+err.Error(), http.StatusBadRequest)
		return
	}
	m := metaFor(id, c, c.problems())
	store.add(m)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(m)
}

// handleCaptureDownload backs GET /api/generate/capture/{id}.
func (s *uiServer) handleCaptureDownload(w http.ResponseWriter, r *http.Request) {
	store, err := s.captures()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	m, ok := store.get(r.PathValue("id"))
	if !ok {
		http.Error(w, "unknown or expired capture", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", m.Name))
	http.ServeFile(w, r, store.path(m.ID))
}

// handleRecordStream backs GET /api/generate/record (SSE): records
// ?selector in ?namespace for ?seconds (capped at maxLiveRecord) with
// recordCapture, sending "progress" events with the running flow count and
// one "done" event with the stored capture's metadata. Closing the page
// stops the recording and discards it.
func (s *uiServer) handleRecordStream(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	subject, err := parseSubjectSelector(q.Get("namespace"), q.Get("selector"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	secs, err := strconv.Atoi(q.Get("seconds"))
	if err != nil || secs <= 0 || time.Duration(secs)*time.Second > maxLiveRecord {
		http.Error(w, fmt.Sprintf("seconds must be between 1 and %d; record longer with %q", int(maxLiveRecord.Seconds()), binName+" record"), http.StatusBadRequest)
		return
	}
	store, err := s.captures()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported by this response writer", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	var mu sync.Mutex
	send := func(event string, v any) {
		data, err := json.Marshal(v)
		if err != nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data)
		flusher.Flush()
	}
	ctx, cancel := context.WithDeadlineCause(r.Context(), time.Now().Add(time.Duration(secs)*time.Second), errRecordDeadline)
	defer cancel()
	id := newCaptureID()
	path := store.path(id)
	last := time.Time{}
	_, recErr := recordCapture(ctx, s.logger, s.core, s.cilium, s.cfg, path, subject, time.Time{}, func(n int) {
		if time.Since(last) >= time.Second {
			last = time.Now()
			send("progress", map[string]int{"flows": n})
		}
	})
	if r.Context().Err() != nil {
		_ = os.Remove(path) // the page went away: nobody will use this capture
		return
	}
	if recErr != nil {
		_ = os.Remove(path)
		send("error", map[string]string{"error": recErr.Error()})
		return
	}
	c, err := readCapture(path)
	if err != nil {
		send("error", map[string]string{"error": err.Error()})
		return
	}
	m := metaFor(id, c, c.problems())
	store.add(m)
	send("done", m)
}

type generateRequest struct {
	CaptureID       string   `json:"captureId"`
	Namespace       string   `json:"namespace"`
	Selector        string   `json:"selector"`
	Direction       string   `json:"direction"`
	PeerLabelKeys   []string `json:"peerLabelKeys"`
	Name            string   `json:"name"`
	Exclude         []string `json:"exclude"`
	AllowIncomplete bool     `json:"allowIncomplete"`
}

// handleGenerate backs POST /api/generate: generateFromCapture over a
// stored capture, exactly as "generate --flows-file" runs it.
func (s *uiServer) handleGenerate(w http.ResponseWriter, r *http.Request) {
	var req generateRequest
	r.Body = http.MaxBytesReader(w, r.Body, policyBodyLimit)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, fmt.Sprintf("invalid JSON: %v", err), http.StatusBadRequest)
		return
	}
	store, err := s.captures()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	m, ok := store.get(req.CaptureID)
	if !ok {
		http.Error(w, "unknown or expired capture; upload or record it again", http.StatusNotFound)
		return
	}
	subject, err := parseSubjectSelector(req.Namespace, req.Selector)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Direction == "" {
		req.Direction = "both"
	}
	opts := generateOptions{subject: subject, direction: req.Direction, peerLabelKeys: req.PeerLabelKeys, name: req.Name, exclude: map[string]bool{}}
	for _, id := range req.Exclude {
		opts.exclude[id] = true
	}
	if err := opts.validate("yaml"); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	c, err := readCapture(store.path(m.ID))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	liveBaseline := func() (api.Rules, []string, error) {
		if s.cilium == nil {
			return nil, nil, errors.New("no cluster connection")
		}
		return fetchBaselineRules(s.logger, s.cilium, subject.namespace)
	}
	res, err := generateFromCapture(s.logger, c, c.problems(), liveBaseline, opts, req.AllowIncomplete)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

// handleVisibilityPolicy backs GET /api/generate/visibility: the policy
// "generate --visibility-policy" prints, for ?namespace, ?selector, ?name
// and ?httpPorts (comma-separated). Pure rendering: nothing is applied.
func (s *uiServer) handleVisibilityPolicy(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	subject, err := parseSubjectSelector(q.Get("namespace"), q.Get("selector"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ports, err := parseHTTPPorts([]string{q.Get("httpPorts")})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	opts := generateOptions{subject: subject, name: q.Get("name")}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"yaml": visibilityPolicy(opts, ports), "name": policyName(opts)})
}
