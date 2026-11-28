// Package metrics publishes the Prometheus metrics of a sello run (contract
// §11): a counter of the refreshes the server rejects with the reuse error and
// a counter of operations by kind and result, on its own registry, served on
// 127.0.0.1:9464/metrics while the run lasts.
package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Addr is where sello serves its metrics.
const Addr = "127.0.0.1:9464"

// ReuseErrorCode is the error_code supabase/auth v2.199.0 answers a refresh
// token reuse with (internal/api/apierrors/errorcode.go:23,
// internal/tokens/service.go:407, 576, 583).
const ReuseErrorCode = "refresh_token_already_used"

// Metrics holds the registry and the counters of one run.
type Metrics struct {
	Registry *prometheus.Registry
	reuse    prometheus.Counter
	ops      *prometheus.CounterVec
}

// New registers the counters on a new registry.
func New() *Metrics {
	m := &Metrics{
		Registry: prometheus.NewRegistry(),
		reuse: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "sello_refresh_reuse_detected_total",
			Help: "Refreshes the server rejected with " + ReuseErrorCode + ".",
		}),
		ops: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "sello_operations_total",
			Help: "Operations sent to the server by kind and result (ok or rejected).",
		}, []string{"kind", "result"}),
	}
	m.Registry.MustRegister(m.reuse, m.ops)
	return m
}

// Observe counts one operation of kind from the status and body of its last
// response; a rejected refresh whose error_code is the reuse error also
// increments the reuse counter.
func (m *Metrics) Observe(kind string, status int, body []byte) {
	if status >= 200 && status < 300 {
		m.ops.WithLabelValues(kind, "ok").Inc()
		return
	}
	m.ops.WithLabelValues(kind, "rejected").Inc()
	var v struct {
		ErrorCode string `json:"error_code"`
	}
	if kind == "refresh" && json.Unmarshal(body, &v) == nil && v.ErrorCode == ReuseErrorCode {
		m.reuse.Inc()
	}
}

// Serve listens on Addr and serves the registry on /metrics until the
// returned function shuts the server down.
func (m *Metrics) Serve() (func() error, error) {
	l, err := net.Listen("tcp", Addr)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{}))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	go srv.Serve(l)
	return func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}, nil
}
