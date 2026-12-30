package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestActivationRestoresLegacyFilter(t *testing.T) {
	dir := t.TempDir()
	a := newApp(dir, "5399")
	c := a.cfg().clone()
	c.Filter = true
	c.Lists = []List{{ID: "own-test", Name: "Own test", Category: "ads", On: true}}
	if err := put(filepath.Join(dir, "adblock"+ext), kindAdblock, c); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.lists.file("own-test"), []byte("||ads.example^\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.stop()
	if err := os.Remove(a.lists.integrityFile()); err != nil {
		t.Fatal(err)
	}

	b := newApp(dir, "5399")
	t.Cleanup(b.stop)
	if b.lists.ready.Load() || b.lists.trusted.Load() {
		t.Fatal("legacy filter unexpectedly trusted before recovery")
	}
	if err := b.prepareFilter(b.cfg()); err != nil {
		t.Fatal(err)
	}
	if !b.lists.ready.Load() || !b.lists.trusted.Load() {
		t.Fatal("filter was not ready after local activation")
	}
	if v := b.lists.cur.Load().Decide(askOf("ads.example", dns.TypeA, ""), b.began); !v.Blocked {
		t.Fatalf("restored list did not block: %+v", v)
	}
}

func TestActivationDownloadsLegacyRemoteList(t *testing.T) {
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("||www.nicehash.com^\n"))
	}))
	defer source.Close()
	dir := t.TempDir()
	a := newApp(dir, "5399")
	c := a.cfg().clone()
	c.Filter = true
	c.Lists = []List{{ID: "crypto-test", Name: "Crypto test", URL: source.URL, Category: "other", On: true}}
	if err := put(filepath.Join(dir, "adblock"+ext), kindAdblock, c); err != nil {
		t.Fatal(err)
	}
	a.stop()
	if err := os.Remove(a.lists.integrityFile()); err != nil {
		t.Fatal(err)
	}
	b := newApp(dir, "5399")
	t.Cleanup(b.stop)
	b.lists.client = source.Client()
	if err := b.prepareFilter(b.cfg()); err != nil {
		t.Fatal(err)
	}
	if v := b.lists.cur.Load().Decide(askOf("www.nicehash.com", dns.TypeA, ""), b.began); !v.Blocked {
		t.Fatalf("remote list did not block: %+v", v)
	}
}

func TestSelfTestResponseReportsDNSFailure(t *testing.T) {
	for _, rcode := range []int{dns.RcodeSuccess, dns.RcodeNameError} {
		if err := selfTestResponse(&dns.Msg{MsgHdr: dns.MsgHdr{Rcode: rcode}}, nil); err != nil {
			t.Fatalf("rcode %d: %v", rcode, err)
		}
	}
	err := selfTestResponse(&dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeServerFailure}}, nil)
	var f *Fail
	if !errors.As(err, &f) || f.Code != "selftest" || !strings.Contains(f.Detail, "SERVFAIL") {
		t.Fatalf("missing DNS response detail: %v", err)
	}
}
