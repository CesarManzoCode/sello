// Package httprec is the HTTP client of sello: it resolves *.sello.test to
// 127.0.0.1 and records every exchange as one line of http.jsonl.
package httprec

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/CesarManzoCode/sello/internal/stack"
)

// Response is a fully read HTTP response; ID is its id in http.jsonl.
type Response struct {
	ID     int
	Status int
	Header http.Header
	Body   []byte
}

// Recorder sends requests and appends each exchange to its http.jsonl file.
// It is safe for concurrent use.
type Recorder struct {
	client *http.Client
	mu     sync.Mutex
	f      *os.File
	lastID int
}

type record struct {
	ID          int         `json:"id"`
	Client      string      `json:"client"`
	TStart      string      `json:"t_start"`
	TEnd        string      `json:"t_end"`
	Method      string      `json:"method"`
	URL         string      `json:"url"`
	ReqHeaders  http.Header `json:"req_headers"`
	ReqBody     string      `json:"req_body"`
	Status      int         `json:"status"`
	RespHeaders http.Header `json:"resp_headers"`
	RespBody    string      `json:"resp_body"`
	Error       *string     `json:"error"`
}

// New creates (or truncates) the http.jsonl file at path.
func New(path string) (*Recorder, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	c := stack.Client()
	c.Timeout = 30 * time.Second
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Recorder{client: c, f: f}, nil
}

// Close closes the http.jsonl file.
func (r *Recorder) Close() error { return r.f.Close() }

// Do sends one request on behalf of client without following redirects and
// records it. A transport error is recorded and returned.
func (r *Recorder) Do(ctx context.Context, client, method, rawURL string, header http.Header, body []byte) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if header != nil {
		req.Header = header.Clone()
	}
	r.mu.Lock()
	r.lastID++
	rec := record{ID: r.lastID, Client: client, Method: method, URL: rawURL, ReqHeaders: req.Header, ReqBody: string(body)}
	start := time.Now()
	r.mu.Unlock()

	var out *Response
	resp, err := r.client.Do(req)
	if err == nil {
		var data []byte
		data, err = io.ReadAll(resp.Body)
		resp.Body.Close()
		out = &Response{ID: rec.ID, Status: resp.StatusCode, Header: resp.Header, Body: data}
		rec.Status, rec.RespHeaders, rec.RespBody = resp.StatusCode, resp.Header, string(data)
	}
	rec.TStart, rec.TEnd = stamp(start), stamp(time.Now())
	if err != nil {
		msg := err.Error()
		rec.Error = &msg
	}
	if werr := r.write(rec); werr != nil && err == nil {
		err = werr
	}
	return out, err
}

// Follow sends a GET and follows up to max redirects, recording every hop.
func (r *Recorder) Follow(ctx context.Context, client, rawURL string, header http.Header, max int) (*Response, error) {
	for hop := 0; ; hop++ {
		resp, err := r.Do(ctx, client, http.MethodGet, rawURL, header, nil)
		if err != nil || resp.Status < 300 || resp.Status > 399 || resp.Header.Get("Location") == "" {
			return resp, err
		}
		if hop == max {
			return resp, fmt.Errorf("more than %d redirects", max)
		}
		base, err := url.Parse(rawURL)
		if err != nil {
			return resp, err
		}
		next, err := base.Parse(resp.Header.Get("Location"))
		if err != nil {
			return resp, err
		}
		rawURL = next.String()
	}
}

func (r *Recorder) write(rec record) error {
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err = r.f.Write(append(line, '\n'))
	return err
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
