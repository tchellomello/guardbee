package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// The e2e suite's capture, trimmed from a live Lab recording of postgres.
const labCaptureFixture = "ui/e2e/fixtures/postgres.flows.jsonl.gz"

func generateTestServer(t *testing.T) (*uiServer, *http.ServeMux) {
	t.Helper()
	srv := &uiServer{logger: slog.Default()}
	t.Cleanup(func() {
		if srv.captureStore != nil {
			_ = os.RemoveAll(srv.captureStore.dir)
		}
	})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/generate", srv.handleGenerate)
	mux.HandleFunc("POST /api/generate/capture", srv.handleCaptureUpload)
	mux.HandleFunc("GET /api/generate/capture/{id}", srv.handleCaptureDownload)
	mux.HandleFunc("GET /api/generate/visibility", srv.handleVisibilityPolicy)
	mux.HandleFunc("GET /api/generate/record", srv.handleRecordStream)
	return srv, mux
}

func serve(mux *http.ServeMux, method, path string, body []byte) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewReader(body)))
	return w
}

func uploadFixture(t *testing.T, mux *http.ServeMux, body []byte) captureMeta {
	t.Helper()
	w := serve(mux, "POST", "/api/generate/capture", body)
	if w.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}
	var m captureMeta
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func generateReq(t *testing.T, mux *http.ServeMux, req generateRequest) (*generateResult, *httptest.ResponseRecorder) {
	t.Helper()
	body, _ := json.Marshal(req)
	w := serve(mux, "POST", "/api/generate", body)
	if w.Code != http.StatusOK {
		return nil, w
	}
	var res generateResult
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	return &res, w
}

func TestGenerateHandlersUploadGenerateDownload(t *testing.T) {
	fixture, err := os.ReadFile(labCaptureFixture)
	if err != nil {
		t.Fatal(err)
	}
	_, mux := generateTestServer(t)
	m := uploadFixture(t, mux, fixture)
	if m.Namespace != "postgres" || m.Selector != "app=postgres" || m.Flows != 84 || len(m.Problems) != 0 {
		t.Fatalf("meta = %+v", m)
	}

	res, w := generateReq(t, mux, generateRequest{CaptureID: m.ID, Namespace: "postgres", Selector: "app=postgres"})
	if res == nil {
		t.Fatalf("generate: %d %s", w.Code, w.Body)
	}
	if !res.SelfCheck.Passed || res.Refused != "" || len(res.Edges) != 3 || !strings.Contains(res.YAML, `"app": "webapp"`) {
		t.Fatalf("result = %+v", res)
	}
	// Empty lists are [] for the UI, never null.
	for _, key := range []string{`"droppedToday":[]`, `"newlyDropped":[]`} {
		if !strings.Contains(w.Body.String(), key) {
			t.Errorf("response lacks %s", key)
		}
	}

	var prom string
	for _, e := range res.Edges {
		if e.Port == 9187 {
			prom = e.ID
		}
	}
	res, _ = generateReq(t, mux, generateRequest{CaptureID: m.ID, Namespace: "postgres", Selector: "app=postgres", Exclude: []string{prom}})
	if res == nil || strings.Contains(res.YAML, "prometheus") || !res.SelfCheck.Passed {
		t.Fatalf("excluded prometheus edge still in policy: %+v", res)
	}

	d := serve(mux, "GET", "/api/generate/capture/"+m.ID, nil)
	if d.Code != http.StatusOK || !bytes.Equal(d.Body.Bytes(), fixture) {
		t.Fatalf("download: %d, %d bytes", d.Code, d.Body.Len())
	}
	if !strings.Contains(d.Header().Get("Content-Disposition"), "attachment") {
		t.Errorf("download is not an attachment: %q", d.Header().Get("Content-Disposition"))
	}
}

func TestGenerateHandlersRefuseBadInput(t *testing.T) {
	fixture, err := os.ReadFile(labCaptureFixture)
	if err != nil {
		t.Fatal(err)
	}
	_, mux := generateTestServer(t)
	if w := serve(mux, "POST", "/api/generate/capture", []byte("not a capture\n")); w.Code != http.StatusBadRequest {
		t.Errorf("garbage upload: %d", w.Code)
	}
	m := uploadFixture(t, mux, fixture)
	cases := []struct {
		name string
		req  generateRequest
		code int
	}{
		{"unknown capture", generateRequest{CaptureID: "nope", Namespace: "postgres", Selector: "app=postgres"}, http.StatusNotFound},
		{"no selector", generateRequest{CaptureID: m.ID, Namespace: "postgres"}, http.StatusBadRequest},
		{"bad direction", generateRequest{CaptureID: m.ID, Namespace: "postgres", Selector: "app=postgres", Direction: "sideways"}, http.StatusBadRequest},
		{"other namespace", generateRequest{CaptureID: m.ID, Namespace: "webapp", Selector: "app=postgres"}, http.StatusUnprocessableEntity},
	}
	for _, c := range cases {
		if _, w := generateReq(t, mux, c.req); w.Code != c.code {
			t.Errorf("%s: got %d (%s), want %d", c.name, w.Code, strings.TrimSpace(w.Body.String()), c.code)
		}
	}
	if w := serve(mux, "GET", "/api/generate/capture/nope", nil); w.Code != http.StatusNotFound {
		t.Errorf("unknown download: %d", w.Code)
	}
	for _, q := range []string{"namespace=postgres&seconds=10", "namespace=postgres&selector=app%3Dpostgres&seconds=0", "namespace=postgres&selector=app%3Dpostgres&seconds=901"} {
		if w := serve(mux, "GET", "/api/generate/record?"+q, nil); w.Code != http.StatusBadRequest {
			t.Errorf("record %s: %d", q, w.Code)
		}
	}
}

// A cut-short capture is refused without a policy unless the gap is
// accepted, as "generate" refuses it with exit 3.
func TestGenerateHandlersIncompleteCapture(t *testing.T) {
	f, err := os.Open(labCaptureFixture)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(plain)), "\n")
	cut := []byte(strings.Join(lines[:len(lines)-1], "\n") + "\n")

	_, mux := generateTestServer(t)
	m := uploadFixture(t, mux, cut)
	req := generateRequest{CaptureID: m.ID, Namespace: "postgres", Selector: "app=postgres"}
	res, _ := generateReq(t, mux, req)
	if res == nil || res.Refused != refusedIncomplete || res.YAML != "" || len(res.Problems) == 0 {
		t.Fatalf("cut-short capture not refused: %+v", res)
	}
	req.AllowIncomplete = true
	res, _ = generateReq(t, mux, req)
	if res == nil || res.Refused != "" || res.YAML == "" {
		t.Fatalf("allowIncomplete did not generate: %+v", res)
	}
}

func TestCaptureStoreEvictsOldest(t *testing.T) {
	cs, err := newCaptureStore()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(cs.dir)
	var ids []string
	for range maxStoredCaptures + 2 {
		id := newCaptureID()
		if err := os.WriteFile(cs.path(id), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		cs.add(captureMeta{ID: id})
		ids = append(ids, id)
	}
	for i, id := range ids {
		_, ok := cs.get(id)
		_, statErr := os.Stat(cs.path(id))
		if want := i >= 2; ok != want || (statErr == nil) != want {
			t.Errorf("capture %d: kept=%v file=%v, want %v", i, ok, statErr == nil, want)
		}
	}
}

func TestRemoveCapturesDeletesTheStore(t *testing.T) {
	fixture, err := os.ReadFile(labCaptureFixture)
	if err != nil {
		t.Fatal(err)
	}
	srv, mux := generateTestServer(t)
	srv.removeCaptures() // no store yet: nothing to do, no panic
	uploadFixture(t, mux, fixture)
	dir := srv.captureStore.dir
	srv.removeCaptures()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("capture dir %s still there: %v", dir, err)
	}
}

func TestVisibilityPolicyHandler(t *testing.T) {
	_, mux := generateTestServer(t)
	w := serve(mux, "GET", "/api/generate/visibility?namespace=orders&selector=app%3Dorders&httpPorts=8080", nil)
	var got struct{ YAML, Name string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if got.Name != "app-orders-generated" || !strings.Contains(got.YAML, `name: "app-orders-generated"`) || !strings.Contains(got.YAML, `port: "8080"`) {
		t.Fatalf("got %+v", got)
	}
	for _, bad := range []string{"?namespace=orders&selector=", "?namespace=orders&selector=app%3Dorders&httpPorts=http"} {
		if w := serve(mux, "GET", "/api/generate/visibility"+bad, nil); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
}
