package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"allwebproxy/internal/session"
)

// isWebSocketUpgrade reports whether r asks to upgrade to a websocket.
func isWebSocketUpgrade(r *http.Request) bool {
	if !strings.EqualFold(firstHeaderValue(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

// wsAddr turns a URL host into a dialable host:port.
func wsAddr(host, scheme string) string {
	h := strings.Trim(host, "[]")
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	if scheme == "https" || scheme == "wss" {
		return net.JoinHostPort(h, "443")
	}
	return net.JoinHostPort(h, "80")
}

// serveWebSocket tunnels a websocket connection to the upstream host.
//
// The proxy never parses frames: after a successful handshake it splices the two
// TCP connections, so extensions such as permessage-deflate keep working end to
// end. Cookies stay server side, and the shared API key is never sent upstream.
func (p *Proxy) serveWebSocket(w http.ResponseWriter, r *http.Request, sess *session.Session, upURL *url.URL) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), p.cfg.UpstreamTimeout)
	defer cancel()

	addr := wsAddr(upURL.Host, upURL.Scheme)
	upConn, err := p.guard.DialContext(ctx, "tcp", addr)
	if err != nil {
		p.log.Warn("websocket dial failed", "url", upURL.String(), "err", err)
		p.fail(w, r, http.StatusBadGateway, "websocket dial failed: "+err.Error())
		return
	}
	if upURL.Scheme == "https" {
		tc := tls.Client(upConn, &tls.Config{ServerName: upURL.Hostname(), MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			upConn.Close()
			p.log.Warn("websocket tls failed", "url", upURL.String(), "err", err)
			p.fail(w, r, http.StatusBadGateway, "websocket tls failed: "+err.Error())
			return
		}
		upConn = tc
	}

	hdr := http.Header{}
	for k, vs := range r.Header {
		lk := strings.ToLower(k)
		if isHopHeader(k) || strings.HasPrefix(lk, "x-awp-") {
			continue
		}
		switch lk {
		case "host", "cookie", "content-length", "origin", "referer", "x-api-key", "x-awp-key":
			continue
		}
		for _, v := range vs {
			hdr.Add(k, v)
		}
	}
	// Connection/Upgrade are hop-by-hop, so they were skipped above and must be
	// re-added for the upstream handshake.
	hdr.Set("Connection", "Upgrade")
	hdr.Set("Upgrade", "websocket")
	if hdr.Get("Sec-WebSocket-Version") == "" {
		hdr.Set("Sec-WebSocket-Version", "13")
	}
	if hdr.Get("User-Agent") == "" {
		hdr.Set("User-Agent", p.cfg.UserAgent)
	}
	// A browser sends the proxy origin; the upstream expects its own.
	hdr.Set("Origin", upURL.Scheme+"://"+upURL.Host)
	if ck := sess.Jar().Cookies(upURL.Host, upURL.Path); len(ck) > 0 {
		var b strings.Builder
		for i, c := range ck {
			if i > 0 {
				b.WriteString("; ")
			}
			b.WriteString(c.Name)
			b.WriteString("=")
			b.WriteString(c.Value)
		}
		hdr.Set("Cookie", b.String())
	}

	outReq := &http.Request{
		Method:     http.MethodGet,
		URL:        &url.URL{Path: upURL.Path, RawQuery: upURL.RawQuery},
		Host:       upURL.Host,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     hdr,
		Body:       http.NoBody,
	}
	if err := outReq.Write(upConn); err != nil {
		upConn.Close()
		p.log.Warn("websocket handshake write failed", "url", upURL.String(), "err", err)
		p.fail(w, r, http.StatusBadGateway, "websocket handshake failed")
		return
	}

	br := bufio.NewReader(upConn)
	upResp, err := http.ReadResponse(br, outReq)
	if err != nil {
		upConn.Close()
		p.log.Warn("websocket handshake read failed", "url", upURL.String(), "err", err)
		p.fail(w, r, http.StatusBadGateway, "websocket handshake failed: "+err.Error())
		return
	}
	if sc := upResp.Cookies(); len(sc) > 0 {
		sess.Jar().SetCookies(upURL.Host, sc)
	}
	if upResp.StatusCode != http.StatusSwitchingProtocols {
		defer upConn.Close()
		defer upResp.Body.Close()
		for k, vs := range upResp.Header {
			if strings.EqualFold(k, "Set-Cookie") {
				continue
			}
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		body, _ := readLimited(upResp, p.cfg.MaxDocumentBytes)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(upResp.StatusCode)
		w.Write(body)
		p.log.Info("websocket refused by upstream", "url", upURL.String(), "status", upResp.StatusCode)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		upConn.Close()
		p.fail(w, r, http.StatusInternalServerError, "websocket needs a hijackable connection")
		return
	}
	clientConn, rw, err := hj.Hijack()
	if err != nil {
		upConn.Close()
		p.fail(w, r, http.StatusInternalServerError, "websocket hijack failed: "+err.Error())
		return
	}

	// Relay the upstream 101 verbatim (minus hop headers we already own).
	resp := &http.Response{
		Status:     "101 Switching Protocols",
		StatusCode: http.StatusSwitchingProtocols,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{},
		Body:       http.NoBody,
	}
	for _, k := range []string{"Upgrade", "Connection", "Sec-WebSocket-Accept", "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions"} {
		if v := upResp.Header.Get(k); v != "" {
			resp.Header.Set(k, v)
		}
	}
	if err := resp.Write(clientConn); err != nil {
		clientConn.Close()
		upConn.Close()
		return
	}

	p.log.Info("websocket open", "url", upURL.String(), "ms", time.Since(start).Milliseconds())
	done := make(chan error, 2)
	go func() { _, e := io.Copy(upConn, rw.Reader); done <- e }()
	go func() { _, e := io.Copy(clientConn, br); done <- e }()
	<-done
	clientConn.Close()
	upConn.Close()
	<-done
	p.log.Info("websocket closed", "url", upURL.String(), "ms", time.Since(start).Milliseconds())
}
