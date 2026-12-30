package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/netutil"
)

// LAN DoT and DoH use the same validated certificate as the LAN API, but
// they are opened only when the separate LAN DNS setting is enabled.
func (s *Server) startDoT(addr string, subnet netip.Prefix, cert tls.Certificate) error {
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		return err
	}
	tlsConfig := serverTLS(cert)
	tlsConfig.NextProtos = []string{"dot"}
	listener := tls.NewListener(netutil.LimitListener(l, 64), tlsConfig)
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { s.serve(w, q, []netip.Prefix{subnet}) })
	x := &dns.Server{Listener: listener, Handler: h, MsgAcceptFunc: accept, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: func() time.Duration { return 15 * time.Second }}
	ready := make(chan struct{})
	x.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = x.ActivateAndServe() }()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		x.Shutdown()
		return errors.New("DoT listener did not start")
	}
	s.mu.Lock()
	s.dot = append(s.dot, x)
	s.dotAddrs = append(s.dotAddrs, "tls://"+l.Addr().String())
	s.mu.Unlock()
	return nil
}

func (s *Server) startDoH(addr string, subnet netip.Prefix, cert tls.Certificate) error {
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		return err
	}
	tlsConfig := serverTLS(cert)
	tlsConfig.NextProtos = []string{"http/1.1"}
	x := &http.Server{Handler: s.dohHandler(subnet), ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0), TLSConfig: tlsConfig}
	s.mu.Lock()
	s.web = append(s.web, x)
	s.dohAddrs = append(s.dohAddrs, "https://"+l.Addr().String()+"/dns-query")
	s.mu.Unlock()
	go func() { _ = x.Serve(tls.NewListener(netutil.LimitListener(l, 64), tlsConfig)) }()
	return nil
}

type dohWriter struct {
	w      http.ResponseWriter
	r      *http.Request
	remote net.Addr
	wrote  bool
}

func (w *dohWriter) Context() context.Context { return w.r.Context() }
func (w *dohWriter) LocalAddr() net.Addr      { return &net.TCPAddr{} }
func (w *dohWriter) RemoteAddr() net.Addr     { return w.remote }
func (w *dohWriter) WriteMsg(m *dns.Msg) error {
	b, err := m.Pack()
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
func (w *dohWriter) Write(b []byte) (int, error) {
	w.w.Header().Set("Content-Type", "application/dns-message")
	w.w.Header().Set("Cache-Control", "no-store")
	n, err := w.w.Write(b)
	w.wrote = n > 0
	return n, err
}
func (w *dohWriter) Close() error        { return nil }
func (w *dohWriter) TsigStatus() error   { return nil }
func (w *dohWriter) TsigTimersOnly(bool) {}
func (w *dohWriter) Hijack()             {}

func (s *Server) dohHandler(subnet netip.Prefix) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dns-query" {
			http.NotFound(w, r)
			return
		}
		remote, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !subnet.Contains(remote.Addr().Unmap()) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var wire []byte
		switch r.Method {
		case http.MethodGet:
			values := r.URL.Query()["dns"]
			if len(values) != 1 || len(values[0]) > 88000 {
				http.Error(w, "bad DNS query", http.StatusBadRequest)
				return
			}
			wire, err = base64.RawURLEncoding.DecodeString(values[0])
		case http.MethodPost:
			kind, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
			if !strings.EqualFold(strings.TrimSpace(kind), "application/dns-message") {
				http.Error(w, "expected application/dns-message", http.StatusUnsupportedMediaType)
				return
			}
			wire, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 65535))
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err != nil || len(wire) < 12 || len(wire) > 65535 {
			http.Error(w, "bad DNS query", http.StatusBadRequest)
			return
		}
		q := new(dns.Msg)
		if q.Unpack(wire) != nil || q.Response || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 || len(q.Answer) != 0 || len(q.Ns) != 0 || len(q.Extra) > 2 || q.IsTsig() != nil {
			http.Error(w, "bad DNS query", http.StatusBadRequest)
			return
		}
		writer := &dohWriter{w: w, r: r, remote: &net.TCPAddr{IP: net.IP(remote.Addr().AsSlice()), Port: int(remote.Port())}}
		s.serve(writer, q, []netip.Prefix{subnet})
		if !writer.wrote {
			http.Error(w, "DNS unavailable", http.StatusServiceUnavailable)
		}
	})
}
