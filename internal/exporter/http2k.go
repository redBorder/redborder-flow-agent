package exporter

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redborder/redborder-flow-agent/internal/config"
	"github.com/redborder/redborder-flow-agent/internal/flow"
	"github.com/redborder/redborder-flow-agent/internal/stats"
)

const (
	http2kFlushInterval   = time.Second
	http2kMinBackoff      = time.Second
	http2kMaxBackoff      = 30 * time.Second
	http2kShutdownTimeout = 10 * time.Second
	http2kDropLogInterval = time.Minute
)

// HTTP2KExporter POSTs batches of JSON flow records to the manager http2k
// (https://http2k.<cdomain>/rbdata/<sensor_uuid>/rb_flow).
//
// Batches wait in a bounded queue and are retried a limited number of times, so an
// http2k outage never blocks the flow table. Discarded flows are counted in the stats.
type HTTP2KExporter struct {
	cfg    config.HTTP2KConfig
	client *http.Client
	logger *slog.Logger
	queue  chan http2kBatch

	flushInterval   time.Duration
	minBackoff      time.Duration
	maxBackoff      time.Duration
	shutdownTimeout time.Duration

	// sendCtx outlives the context of Start: the last flows are sent after it is cancelled
	sendCtx     context.Context
	cancelSend  context.CancelFunc
	started     atomic.Bool
	done        chan struct{}
	lastDropLog time.Time
}

type http2kBatch struct {
	body  []byte
	flows int
}

// http2kStatusError is a response outside 2xx.
type http2kStatusError int

func (e http2kStatusError) Error() string {
	return fmt.Sprintf("http2k answered %d %s", int(e), http.StatusText(int(e)))
}

// NewHTTP2KExporter creates the http2k exporter. It fails if the CA file can't be used.
func NewHTTP2KExporter(cfg *config.HTTP2KConfig) (*HTTP2KExporter, error) {
	c := *cfg
	if err := c.Validate(); err != nil {
		return nil, err
	}

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: c.Insecure}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read http2k ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no valid certificate in http2k ca_file %s", c.CAFile)
		}
		tlsConfig.RootCAs = pool
	}

	sendCtx, cancel := context.WithCancel(context.Background())
	return &HTTP2KExporter{
		cfg: c,
		client: &http.Client{
			Timeout: time.Duration(c.TimeoutSec) * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:     tlsConfig,
				DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				TLSHandshakeTimeout: 5 * time.Second,
				MaxIdleConnsPerHost: c.Workers,
				IdleConnTimeout:     90 * time.Second,
				ForceAttemptHTTP2:   true,
			},
			// Flows only go to the configured host
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		logger:          slog.Default(),
		queue:           make(chan http2kBatch, max(1, c.QueueSize/c.BatchSize)),
		flushInterval:   http2kFlushInterval,
		minBackoff:      http2kMinBackoff,
		maxBackoff:      http2kMaxBackoff,
		shutdownTimeout: http2kShutdownTimeout,
		sendCtx:         sendCtx,
		cancelSend:      cancel,
		done:            make(chan struct{}),
	}, nil
}

// Start batches the flows until inChan is closed. It doesn't stop when ctx is cancelled:
// the flow table flushes its active flows after that, and they must be sent too. Close
// limits how long the pending batches can take.
func (e *HTTP2KExporter) Start(_ context.Context, inChan <-chan *flow.Record) error {
	e.started.Store(true)
	defer close(e.done)

	e.logger.Info("http2k flow exporter running", "url", e.cfg.URL, "ca_file", e.cfg.CAFile)
	if e.cfg.Insecure {
		e.logger.Warn("http2k certificate verification is disabled, the manager is not authenticated")
	}

	var workers sync.WaitGroup
	for i := 0; i < e.cfg.Workers; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for batch := range e.queue {
				e.deliver(batch)
			}
		}()
	}

	var buf bytes.Buffer
	flows := 0
	flush := func() {
		if flows > 0 {
			e.enqueue(buf.Bytes(), flows)
			buf.Reset()
			flows = 0
		}
	}

	ticker := time.NewTicker(e.flushInterval)
	defer ticker.Stop()

	for {
		select {
		case rec, ok := <-inChan:
			if !ok {
				flush()
				close(e.queue)
				workers.Wait()
				return nil
			}
			data, err := json.Marshal(formatJSONRecord(rec))
			if err != nil {
				e.drop(1, "invalid flow", err)
				continue
			}
			buf.Write(data)
			buf.WriteByte('\n')
			flows++
			if flows >= e.cfg.BatchSize {
				flush()
			}
		case <-ticker.C:
			// With batches already waiting, fill this one up instead of using a queue slot for a few flows
			if len(e.queue) == 0 {
				flush()
			}
		}
	}
}

func (e *HTTP2KExporter) enqueue(data []byte, flows int) {
	body := bytes.Clone(data)
	if e.cfg.Compression == "zlib" {
		var compressed bytes.Buffer
		w := zlib.NewWriter(&compressed)
		_, _ = w.Write(data)
		_ = w.Close()
		body = compressed.Bytes()
	}

	select {
	case e.queue <- http2kBatch{body: body, flows: flows}:
	default:
		stats.GlobalCollector.AddExportDroppedFlows(uint64(flows))
		if now := time.Now(); now.Sub(e.lastDropLog) >= http2kDropLogInterval {
			e.lastDropLog = now
			e.logger.Error("http2k queue is full, discarding flows", "flows", flows)
		}
	}
}

// deliver sends a batch, waiting longer after each failure.
func (e *HTTP2KExporter) deliver(batch http2kBatch) {
	backoff := e.minBackoff
	for attempt := 0; ; attempt++ {
		err := e.post(batch.body)
		if err == nil {
			return
		}
		stats.GlobalCollector.IncExportErrors()

		if e.sendCtx.Err() != nil {
			e.drop(batch.flows, "shutting down", err)
			return
		}
		if !http2kRetryable(err) {
			e.drop(batch.flows, "batch rejected", err)
			return
		}
		if attempt >= e.cfg.MaxRetries {
			e.drop(batch.flows, "too many retries", err)
			return
		}

		// Jitter, so that the sensors don't come back all at once after an outage
		wait := backoff/2 + time.Duration(rand.Int63n(int64(backoff/2)+1))
		e.logger.Warn("Failed to send flows to http2k, retrying", "attempt", attempt+1, "wait", wait, "err", err)
		select {
		case <-time.After(wait):
		case <-e.sendCtx.Done():
		}
		backoff = min(backoff*2, e.maxBackoff)
	}
}

func (e *HTTP2KExporter) post(body []byte) error {
	req, err := http.NewRequestWithContext(e.sendCtx, http.MethodPost, e.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "redborder-flow-agent")
	if e.cfg.Compression == "zlib" {
		req.Header.Set("Content-Encoding", "deflate") // zlib format, RFC 9110
	}

	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024)) // lets the connection be reused

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return http2kStatusError(resp.StatusCode)
	}
	return nil
}

// http2kRetryable reports whether the same batch may be accepted later. 403 is included:
// http2k rejects a new sensor until the manager adds it to its configuration.
func http2kRetryable(err error) bool {
	status, ok := err.(http2kStatusError)
	if !ok {
		return true
	}
	switch int(status) {
	case http.StatusForbidden, http.StatusRequestTimeout, http.StatusTooManyRequests:
		return true
	}
	return status >= 500
}

func (e *HTTP2KExporter) drop(flows int, reason string, err error) {
	stats.GlobalCollector.AddExportDroppedFlows(uint64(flows))
	e.logger.Error("Discarding flows for http2k", "flows", flows, "reason", reason, "err", err)
}

// Close waits for the pending batches, up to shutdownTimeout. The channel given to Start
// must be closed before.
func (e *HTTP2KExporter) Close() error {
	defer e.client.CloseIdleConnections()
	defer e.cancelSend()
	if !e.started.Load() {
		return nil
	}

	select {
	case <-e.done:
		return nil
	case <-time.After(e.shutdownTimeout):
	}
	e.cancelSend()
	<-e.done
	return fmt.Errorf("http2k exporter closed with flows pending after %s", e.shutdownTimeout)
}
