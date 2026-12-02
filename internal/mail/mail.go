// Package mail reads the Mailpit sink of the bench through the recording HTTP
// client and extracts the link and the 6-digit OTP from raw messages.
package mail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	netmail "net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/CesarManzoCode/sello/internal/httprec"
)

// API is the Mailpit v1 API of the bench.
const API = "http://mail.sello.test:58025/api/v1"

const poll = 25 * time.Millisecond

// Client reads messages from Mailpit.
type Client struct{ rec *httprec.Recorder }

// New returns a Mailpit client that records its requests in rec.
func New(rec *httprec.Recorder) *Client { return &Client{rec: rec} }

// Raw waits up to timeout for a message addressed to to and returns the raw
// MIME of the newest one (GET /api/v1/message/{id}/raw).
func (c *Client) Raw(ctx context.Context, client, to string, timeout time.Duration) ([]byte, error) {
	search := API + "/search?" + url.Values{"query": {"to:" + to}, "limit": {"1"}}.Encode()
	deadline := time.Now().Add(timeout)
	for {
		resp, err := c.rec.Do(ctx, client, "GET", search, nil, nil)
		if err != nil {
			return nil, err
		}
		if resp.Status != 200 {
			return nil, fmt.Errorf("mailpit search: status %d", resp.Status)
		}
		var res struct{ Messages []struct{ ID string } }
		if err := json.Unmarshal(resp.Body, &res); err != nil {
			return nil, fmt.Errorf("mailpit search: %w", err)
		}
		if len(res.Messages) > 0 {
			raw, err := c.rec.Do(ctx, client, "GET", API+"/message/"+url.PathEscape(res.Messages[0].ID)+"/raw", nil, nil)
			if err != nil {
				return nil, err
			}
			if raw.Status != 200 {
				return nil, fmt.Errorf("mailpit raw: status %d", raw.Status)
			}
			return raw.Body, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("no message to %s within %s", to, timeout)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(poll):
		}
	}
}

var (
	hrefRe = regexp.MustCompile(`href="([^"]+)"`)
	otpRe  = regexp.MustCompile(`(?:^|[^0-9A-Za-z])([0-9]{6})(?:[^0-9A-Za-z]|$)`)
)

// Link returns the first href of the decoded body of a raw message.
func Link(raw []byte) (string, error) {
	body, err := Body(raw)
	if err != nil {
		return "", err
	}
	m := hrefRe.FindStringSubmatch(body)
	if m == nil {
		return "", errors.New("no link in message")
	}
	return html.UnescapeString(m[1]), nil
}

// OTP returns the 6-digit code of the decoded body, ignoring the links.
func OTP(raw []byte) (string, error) {
	body, err := Body(raw)
	if err != nil {
		return "", err
	}
	m := otpRe.FindStringSubmatch(hrefRe.ReplaceAllString(body, ""))
	if m == nil {
		return "", errors.New("no 6-digit code in message")
	}
	return m[1], nil
}

// Body decodes the text of a raw message: every part of a multipart message,
// each according to its Content-Transfer-Encoding.
func Body(raw []byte) (string, error) {
	msg, err := netmail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	return decode(msg.Header.Get("Content-Type"), msg.Header.Get("Content-Transfer-Encoding"), msg.Body)
}

func decode(contentType, encoding string, r io.Reader) (string, error) {
	media, params, err := mime.ParseMediaType(contentType)
	if err == nil && strings.HasPrefix(media, "multipart/") {
		var out strings.Builder
		mr := multipart.NewReader(r, params["boundary"])
		for {
			p, err := mr.NextRawPart()
			if err == io.EOF {
				return out.String(), nil
			}
			if err != nil {
				return "", err
			}
			s, err := decode(p.Header.Get("Content-Type"), p.Header.Get("Content-Transfer-Encoding"), p)
			if err != nil {
				return "", err
			}
			out.WriteString(s)
		}
	}
	if strings.EqualFold(strings.TrimSpace(encoding), "quoted-printable") {
		r = quotedprintable.NewReader(r)
	}
	data, err := io.ReadAll(r)
	return string(data), err
}
