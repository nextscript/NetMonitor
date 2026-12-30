package main

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestHealthRoundsAndRecovery(t *testing.T) {
	p := &peer{u: Upstream{ID: "test", Name: "Test", Addr: "127.0.0.1"}}
	now := time.Now()
	for i := 1; i <= 3; i++ {
		p.observe(now.Add(time.Duration(i)*time.Second), 0, nil, context.DeadlineExceeded, "check")
		row := p.row(now)
		want := "limited"
		if i == 3 {
			want = "down"
		}
		if row.State != want || row.ConsecutiveFailures != i {
			t.Fatalf("round %d: %+v", i, row)
		}
	}
	m := new(dns.Msg)
	m.Rcode = dns.RcodeNameError
	p.observe(now.Add(4*time.Second), 12, m, nil, "adaptive")
	if row := p.row(now); row.State != "ok" || row.N != 0 || row.LastRttMs != 12 {
		t.Fatalf("recovery: %+v", row)
	}
	p.observe(now.Add(2*time.Second), 0, nil, errors.New("late"), "check")
	if row := p.row(now); row.State != "ok" {
		t.Fatalf("late result overwrote success: %+v", row)
	}
}

func TestSecurityErrorRejectsOlderBenchmark(t *testing.T) {
	p := &peer{u: Upstream{ID: "test", Name: "Test", Addr: "tls://resolver.invalid"}}
	now := time.Now()
	p.observe(now.Add(time.Second), 0, nil, x509.HostnameError{}, "request")
	m := new(dns.Msg)
	m.Rcode = dns.RcodeSuccess
	p.observe(now, 10, m, nil, "benchmark")
	if row := p.row(now); row.State != "security" {
		t.Fatalf("late benchmark cleared certificate error: %+v", row)
	}
}

func TestEncryptedOnlyFailsClosed(t *testing.T) {
	r := newResolvers(func() []string { return []string{"127.0.0.1"} })
	c := defaults()
	c.EncryptedOnly = true
	c.Custom = true
	c.Upstreams = []Upstream{{ID: "plain", Name: "Plain", Addr: "127.0.0.1", Policy: "none", On: true}}
	r.apply(c, true)
	if len(r.eligible()) != 0 {
		t.Fatal("plaintext upstream remains eligible")
	}
	if _, err := r.ask(context.Background(), question("example.com.", dns.TypeA)); err == nil {
		t.Fatal("router fallback answered")
	}
	rows, _ := r.rows()
	if len(rows) != 1 || rows[0].State != "invalid" {
		t.Fatalf("status: %+v", rows)
	}
}

func TestFilterUnavailableFailsClosed(t *testing.T) {
	f := newFake(t, normalAnswers)
	s, addr := server(t, nil, "", f)
	s.lists.ready.Store(false)
	if got := ask(t, addr, "example.com", dns.TypeA).Rcode; got != dns.RcodeServerFailure {
		t.Fatalf("unready filter returned %d", got)
	}
	if f.n.Load() != 0 {
		t.Fatal("request reached upstream without filter")
	}
	s.lists.ready.Store(true)
	if got := ask(t, addr, "example.com", dns.TypeA).Rcode; got != dns.RcodeSuccess {
		t.Fatalf("ready filter returned %d", got)
	}
}

func TestLanAPIRequiresHTTPS(t *testing.T) {
	a, port := apiApp(t)
	err := a.setAPI(apiWish{On: true, Lan: true, Port: port, User: "test", Password: "long password"})
	var f *Fail
	if !errors.As(err, &f) || f.Code != "apitls" {
		t.Fatalf("LAN API accepted without TLS: %v", err)
	}
	if a.cfg().Api.On {
		t.Fatal("rejected LAN configuration was saved")
	}
}

func TestFilterRebuildKeepsLastGood(t *testing.T) {
	c := defaults()
	c.Lists = []List{{ID: "test", Name: "Test", Category: "ads", On: true}}
	l := newLists(t.TempDir(), nil, func() *Config { return c }, &Hits{}, func() {})
	if err := os.WriteFile(l.file("test"), []byte("||blocked.example^\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l.rebuild()
	if !l.ready.Load() {
		t.Fatal("valid list was not installed")
	}
	old := l.cur.Load()
	if err := os.Remove(l.file("test")); err != nil {
		t.Fatal(err)
	}
	l.rebuild()
	if !l.ready.Load() || l.cur.Load() != old {
		t.Fatal("invalid rebuild replaced the last good filter")
	}
}

func TestCheckSingleFlight(t *testing.T) {
	entered, release := make(chan struct{}, 1), make(chan struct{})
	f := newFake(t, func(q, m *dns.Msg) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		normalAnswers(q, m)
	})
	r := newResolvers(func() []string { return nil })
	c := defaults()
	c.Upstreams = []Upstream{{ID: "test", Name: "Test", Addr: "udp://" + f.addr, Policy: "none", On: true}}
	r.apply(c, true)
	first, second := make(chan int, 1), make(chan int, 1)
	go func() { first <- r.check(context.Background(), "test") }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("check did not start")
	}
	go func() { second <- r.check(context.Background(), "test") }()
	time.Sleep(50 * time.Millisecond)
	close(release)
	if a, b := <-first, <-second; a != 1 || b != 1 {
		t.Fatalf("results %d, %d", a, b)
	}
	if n := f.n.Load(); n != 1 {
		t.Fatalf("%d duplicate checks", n)
	}
}

func TestNiceHashBlacklistSubdomains(t *testing.T) {
	for _, rule := range []string{"||nicehash.com^", "0.0.0.0 nicehash.com", "127.0.0.1 nicehash.com"} {
		t.Run(rule, func(t *testing.T) {
			f := newFake(t, normalAnswers)
			_, addr := server(t, nil, rule+"\n", f)
			for _, name := range []string{"nicehash.com", "www.nicehash.com"} {
				for _, network := range []bool{false, true} {
					for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS} {
						client := &dns.Client{Timeout: time.Second}
						if network {
							client.Net = "tcp"
						}
						m, _, err := client.Exchange(question(dns.Fqdn(name), typ), addr)
						if err != nil {
							t.Fatal(err)
						}
						o := m.IsEdns0()
						filtered := false
						if o != nil {
							for _, opt := range o.Option {
								if e, ok := opt.(*dns.EDNS0_EDE); ok && e.InfoCode == dns.ExtendedErrorCodeFiltered {
									filtered = true
								}
							}
						}
						if !filtered {
							t.Fatalf("%s %s TCP=%v was not filtered: %v", name, dns.Type(typ), network, m)
						}
					}
				}
			}
			if f.n.Load() != 0 {
				t.Fatal("blacklisted request reached upstream")
			}
		})
	}
}

func TestFindNiceHashInActiveLists(t *testing.T) {
	f := newFilter()
	for _, row := range []struct{ id, content string }{{"crypto", "! Format: AdGuard\n||nicehash.com^\n"}, {"other", "||other.example^\n"}} {
		if err := f.load(List{ID: row.id, Name: row.id, Category: "other", On: true}, strings.NewReader(row.content)); err != nil {
			t.Fatal(err)
		}
	}
	f.finish()
	got := f.findLists("www.nicehash.com")
	if len(got) != 1 || got[0].ID != "crypto" || got[0].Kind != "block" {
		t.Fatalf("matches: %+v", got)
	}
}

func TestSearchAcceptsURL(t *testing.T) {
	for input, want := range map[string]string{
		"https://www.nicehash.com/":           "www.nicehash.com",
		"https://www.nicehash.com/path?q=1":   "www.nicehash.com",
		"http://www.nicehash.com:8080/a":      "www.nicehash.com",
		"www.nicehash.com":                    "www.nicehash.com",
		"ftp://www.nicehash.com/":             "",
		"https://user:pass@www.nicehash.com/": "",
	} {
		if got := testName(input); got != want {
			t.Fatalf("%q: %q, want %q", input, got, want)
		}
	}
}

func TestCombinedSearchFindsOwnRule(t *testing.T) {
	a, _ := apiApp(t)
	if err := a.change(func(c *Config) error { c.Own = "||nicehash.com^"; return nil }); err != nil {
		t.Fatal(err)
	}
	f := a.lists.cur.Load()
	result := a.testResult("www.nicehash.com", f)
	v := result["verdict"].(Verdict)
	if !v.Blocked || v.Reason != "user-block" || len(f.findLists("www.nicehash.com")) != 0 {
		t.Fatalf("combined search: %+v", result)
	}
}
