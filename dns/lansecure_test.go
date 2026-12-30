package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDoHLocalAndFiltered(t *testing.T) {
	t.Parallel()
	up := newFake(t, normalAnswers)
	s, _ := server(t, nil, "||ads.example^\n", up)
	h := s.dohHandler(netip.MustParsePrefix("127.0.0.0/8"))
	query := func(name string) []byte {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), dns.TypeA)
		b, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	call := func(method, name, kind, remote string) (int, *dns.Msg) {
		t.Helper()
		wire := query(name)
		path, body := "/dns-query?dns="+base64.RawURLEncoding.EncodeToString(wire), strings.NewReader("")
		if method == http.MethodPost {
			path, body = "/dns-query", strings.NewReader(string(wire))
		}
		r := httptest.NewRequest(method, path, body)
		r.RemoteAddr = remote
		r.Header.Set("Content-Type", kind)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			return w.Code, nil
		}
		if w.Header().Get("Content-Type") != "application/dns-message" {
			t.Fatal("wrong DoH content type")
		}
		m := new(dns.Msg)
		if err := m.Unpack(w.Body.Bytes()); err != nil {
			t.Fatal(err)
		}
		return w.Code, m
	}
	code, m := call(http.MethodGet, "a.example", "", "127.0.0.1:1234")
	if code != 200 || ip(m) != "192.0.2.1" {
		t.Fatalf("DoH GET: %d %v", code, m)
	}
	code, m = call(http.MethodPost, "www.ads.example", "application/dns-message", "127.0.0.1:1234")
	if code != 200 || ip(m) != "0.0.0.0" {
		t.Fatalf("DoH filter: %d %v", code, m)
	}
	if code, _ := call(http.MethodPost, "a.example", "text/plain", "127.0.0.1:1234"); code != 415 {
		t.Fatalf("content type: %d", code)
	}
	if code, _ := call(http.MethodGet, "a.example", "", "192.0.2.2:1234"); code != 403 {
		t.Fatalf("foreign client: %d", code)
	}
}

func TestEncryptedLANListeners(t *testing.T) {
	t.Parallel()
	up := newFake(t, normalAnswers)
	s, _ := server(t, nil, "", up)
	certPEM, keyPEM, _ := testAPICertificate(t, time.Now().Add(time.Hour))
	cert, _, err := checkedAPICertificate([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	subnet := netip.MustParsePrefix("127.0.0.0/8")
	if err := s.startDoT("127.0.0.1:0", subnet, cert); err != nil {
		t.Fatal(err)
	}
	if err := s.startDoH("127.0.0.1:0", subnet, cert); err != nil {
		t.Fatal(err)
	}
	dot, doh := s.encryptedListening()
	if len(dot) != 1 || len(doh) != 1 {
		t.Fatalf("listeners: %v %v", dot, doh)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(certPEM)) {
		t.Fatal("cannot trust test certificate")
	}
	client := &dns.Client{Net: "tcp-tls", Timeout: 3 * time.Second, TLSConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}
	q := new(dns.Msg)
	q.SetQuestion("a.example.", dns.TypeA)
	m, _, err := client.Exchange(q, strings.TrimPrefix(dot[0], "tls://"))
	if err != nil || ip(m) != "192.0.2.1" {
		t.Fatalf("DoT exchange: %v %v", m, err)
	}
	packed, _ := q.Pack()
	url := doh[0] + "?dns=" + base64.RawURLEncoding.EncodeToString(packed)
	httpClient := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}}
	r, err := httpClient.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	m = new(dns.Msg)
	if r.StatusCode != 200 || m.Unpack(b) != nil || ip(m) != "192.0.2.1" {
		t.Fatalf("DoH exchange: %d %v", r.StatusCode, m)
	}
	dotAddr, dohAddr := strings.TrimPrefix(dot[0], "tls://"), strings.SplitN(strings.TrimPrefix(doh[0], "https://"), "/", 2)[0]
	s.stopEncrypted()
	dot, doh = s.encryptedListening()
	if len(dot) != 0 || len(doh) != 0 {
		t.Fatalf("encrypted listeners still advertised after stop: %v %v", dot, doh)
	}
	for _, addr := range []string{dotAddr, dohAddr} {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			conn.Close()
			t.Fatalf("encrypted listener remains open: %s", addr)
		}
	}
}
