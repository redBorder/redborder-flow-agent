package exporter

import (
	"bufio"
	"compress/zlib"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/redborder/redborder-flow-agent/internal/config"
	"github.com/redborder/redborder-flow-agent/internal/flow"
	"github.com/redborder/redborder-flow-agent/internal/stats"
)

const http2kTestPath = "/rbdata/bd2fe2c3-d0ff-4c27-aef9-122b698239b9/rb_flow"

// fakeHTTP2K stores the flows it accepts. status decides the answer to each request (1, 2...).
type fakeHTTP2K struct {
	*httptest.Server
	mu       sync.Mutex
	requests int
	flows    []map[string]interface{}
	errs     []string
}

func newFakeHTTP2K(t *testing.T, status func(n int) int) *fakeHTTP2K {
	t.Helper()
	f := &fakeHTTP2K{}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests++
		if code := status(f.requests); code != http.StatusAccepted {
			w.WriteHeader(code)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != http2kTestPath {
			f.errs = append(f.errs, r.Method+" "+r.URL.Path)
		}
		var body io.Reader = r.Body
		if r.Header.Get("Content-Encoding") == "deflate" {
			zr, err := zlib.NewReader(r.Body)
			if err != nil {
				f.errs = append(f.errs, err.Error())
				return
			}
			body = zr
		}
		scanner := bufio.NewScanner(body)
		for scanner.Scan() {
			var m map[string]interface{}
			if err := json.Unmarshal(scanner.Bytes(), &m); err != nil {
				f.errs = append(f.errs, err.Error())
				continue
			}
			f.flows = append(f.flows, m)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	f.Config.ErrorLog = nil
	t.Cleanup(f.Close)
	return f
}

func (f *fakeHTTP2K) snapshot(t *testing.T) (int, []map[string]interface{}) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.errs) > 0 {
		t.Fatalf("invalid requests: %v", f.errs)
	}
	return f.requests, f.flows
}

func (f *fakeHTTP2K) caFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.Certificate().Raw})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newTestHTTP2K(t *testing.T, cfg config.HTTP2KConfig) *HTTP2KExporter {
	t.Helper()
	e, err := NewHTTP2KExporter(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.flushInterval = 10 * time.Millisecond
	e.minBackoff = 2 * time.Millisecond
	e.maxBackoff = 5 * time.Millisecond
	e.shutdownTimeout = 5 * time.Second
	return e
}

func testFlow(sensorUUID string) *flow.Record {
	now := time.Now()
	return &flow.Record{
		SrcIP: net.ParseIP("10.0.0.1"), DstIP: net.ParseIP("8.8.8.8"), SrcPort: 51234, DstPort: 443,
		IPProto: 6, StartTime: now, LastSeen: now, TotalBytes: 100, TotalPackets: 1,
		ExtraEnrichments: map[string]string{"sensor_uuid": sensorUUID},
	}
}

// export sends n flows, closes the channel like the flow table does and closes the exporter.
func export(t *testing.T, e *HTTP2KExporter, n int) error {
	t.Helper()
	ch := make(chan *flow.Record, n)
	for i := 0; i < n; i++ {
		ch <- testFlow("flow-sensor")
	}
	close(ch)
	if err := e.Start(context.Background(), ch); err != nil {
		t.Fatal(err)
	}
	return e.Close()
}

func droppedFlows() uint64 { return stats.GlobalCollector.GetSnapshot().ExportDroppedFlows }

func accepted(int) int { return http.StatusAccepted }

func TestHTTP2KSendsBatches(t *testing.T) {
	for _, compression := range []string{"zlib", "none"} {
		t.Run(compression, func(t *testing.T) {
			srv := newFakeHTTP2K(t, accepted)
			e := newTestHTTP2K(t, config.HTTP2KConfig{
				URL: srv.URL + http2kTestPath, CAFile: srv.caFile(t), BatchSize: 10, Compression: compression,
			})
			if err := export(t, e, 25); err != nil {
				t.Fatal(err)
			}
			requests, flows := srv.snapshot(t)
			if len(flows) != 25 || requests < 3 {
				t.Fatalf("got %d flows in %d requests, want 25 in 3 or more", len(flows), requests)
			}
			// The flow sensor of the record must survive, the URL has the uuid of the IPS
			if flows[0]["sensor_uuid"] != "flow-sensor" || flows[0]["lan_ip"] != "10.0.0.1" || flows[0]["wan_ip"] != "8.8.8.8" {
				t.Errorf("unexpected flow: %v", flows[0])
			}
		})
	}
}

func TestHTTP2KFlushesIncompleteBatch(t *testing.T) {
	srv := newFakeHTTP2K(t, accepted)
	e := newTestHTTP2K(t, config.HTTP2KConfig{URL: srv.URL + http2kTestPath, CAFile: srv.caFile(t)})
	ch := make(chan *flow.Record, 1)
	go func() { _ = e.Start(context.Background(), ch) }()
	ch <- testFlow("a")

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, flows := srv.snapshot(t); len(flows) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the flow was not sent until the batch was full")
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(ch)
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestHTTP2KRetries(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		failures int
		requests int
		flows    int
	}{
		{"server error", http.StatusBadGateway, 2, 3, 5},
		{"sensor not known yet", http.StatusForbidden, 2, 3, 5},
		{"bad request is not retried", http.StatusBadRequest, 2, 1, 0},
		{"redirect is not followed", http.StatusTemporaryRedirect, 2, 1, 0},
		{"gives up", http.StatusServiceUnavailable, 100, 4, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newFakeHTTP2K(t, func(n int) int {
				if n <= tt.failures {
					return tt.status
				}
				return http.StatusAccepted
			})
			e := newTestHTTP2K(t, config.HTTP2KConfig{URL: srv.URL + http2kTestPath, CAFile: srv.caFile(t), MaxRetries: 3})
			before := droppedFlows()
			if err := export(t, e, 5); err != nil {
				t.Fatal(err)
			}
			requests, flows := srv.snapshot(t)
			if requests != tt.requests || len(flows) != tt.flows {
				t.Errorf("got %d requests and %d flows, want %d and %d", requests, len(flows), tt.requests, tt.flows)
			}
			if dropped := droppedFlows() - before; dropped != uint64(5-tt.flows) {
				t.Errorf("counted %d dropped flows, want %d", dropped, 5-tt.flows)
			}
		})
	}
}

func TestHTTP2KVerifiesCertificate(t *testing.T) {
	srv := newFakeHTTP2K(t, accepted)

	e := newTestHTTP2K(t, config.HTTP2KConfig{URL: srv.URL + http2kTestPath})
	if err := export(t, e, 1); err != nil {
		t.Fatal(err)
	}
	if requests, _ := srv.snapshot(t); requests != 0 {
		t.Fatal("flows sent to a server with an untrusted certificate")
	}

	e = newTestHTTP2K(t, config.HTTP2KConfig{URL: srv.URL + http2kTestPath, Insecure: true})
	if err := export(t, e, 1); err != nil {
		t.Fatal(err)
	}
	if _, flows := srv.snapshot(t); len(flows) != 1 {
		t.Fatal("flows not sent with insecure")
	}
}

func TestHTTP2KFullQueueDoesNotBlock(t *testing.T) {
	release := make(chan struct{})
	srv := newFakeHTTP2K(t, func(int) int { <-release; return http.StatusAccepted })
	e := newTestHTTP2K(t, config.HTTP2KConfig{
		URL: srv.URL + http2kTestPath, CAFile: srv.caFile(t), BatchSize: 10, QueueSize: 20, Workers: 1,
	})
	before := droppedFlows()
	ch := make(chan *flow.Record) // unbuffered: every send proves that Start keeps reading
	go func() { _ = e.Start(context.Background(), ch) }()
	for i := 0; i < 100; i++ {
		select {
		case ch <- testFlow("a"):
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatal("the exporter blocked with http2k stuck")
		}
	}
	close(ch)
	close(release)
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	_, flows := srv.snapshot(t)
	dropped := droppedFlows() - before
	if dropped == 0 || uint64(len(flows))+dropped != 100 {
		t.Errorf("delivered %d + dropped %d, want 100 with some dropped", len(flows), dropped)
	}
}

func TestHTTP2KSendsFlowsFlushedAfterCancel(t *testing.T) {
	srv := newFakeHTTP2K(t, accepted)
	e := newTestHTTP2K(t, config.HTTP2KConfig{URL: srv.URL + http2kTestPath, CAFile: srv.caFile(t)})
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan *flow.Record, 10)
	go func() { _ = e.Start(ctx, ch) }()
	ch <- testFlow("a")
	cancel()
	time.Sleep(20 * time.Millisecond)
	ch <- testFlow("b")
	close(ch)
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if _, flows := srv.snapshot(t); len(flows) != 2 {
		t.Errorf("got %d flows, want 2", len(flows))
	}
}

func TestHTTP2KCloseIsBounded(t *testing.T) {
	srv := newFakeHTTP2K(t, func(int) int { return http.StatusServiceUnavailable })
	e := newTestHTTP2K(t, config.HTTP2KConfig{URL: srv.URL + http2kTestPath, CAFile: srv.caFile(t), MaxRetries: 1000000})
	e.shutdownTimeout = 50 * time.Millisecond
	before := droppedFlows()
	ch := make(chan *flow.Record, 3)
	go func() { _ = e.Start(context.Background(), ch) }()
	for i := 0; i < 3; i++ {
		ch <- testFlow("a")
	}
	close(ch)
	for !e.started.Load() {
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	if err := e.Close(); err == nil {
		t.Error("Close must report the pending flows")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("Close took %s", elapsed)
	}
	if dropped := droppedFlows() - before; dropped != 3 {
		t.Errorf("counted %d dropped flows, want 3", dropped)
	}
}

func TestNewHTTP2KExporterRejectsBadConfig(t *testing.T) {
	notPEM := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	url := "https://http2k.redborder.cluster" + http2kTestPath
	for name, cfg := range map[string]config.HTTP2KConfig{
		"no url":          {},
		"bad scheme":      {URL: "ftp://http2k" + http2kTestPath},
		"bad compression": {URL: url, Compression: "snappy"},
		"missing ca":      {URL: url, CAFile: "/nonexistent/ca.pem"},
		"invalid ca":      {URL: url, CAFile: notPEM},
	} {
		if _, err := NewHTTP2KExporter(&cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
