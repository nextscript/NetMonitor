package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
	"golang.org/x/crypto/blake2b"
)

func eq[T comparable](t *testing.T, got, want T, what ...any) {
	t.Helper()
	if got != want {
		t.Fatalf("%v: %v statt %v", what, got, want)
	}
}

// pair: gleicher Port für UDP und TCP; Windows hält manche TCP-Bereiche reserviert, dann der nächste.
func pair(t testing.TB) (net.PacketConn, net.Listener) {
	for range 2000 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if l, err := net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			return pc, l
		}
		defer pc.Close() // erst am Ende, sonst kommt derselbe Port wieder
	}
	t.Fatal("kein Port frei")
	return nil, nil
}

// fake ist ein DNS-Server auf dem eigenen PC mit vorgegebenen Antworten.
type fake struct {
	addr string
	n    atomic.Int64
	h    func(q, m *dns.Msg)
	srv  []*dns.Server
}

func newFake(t testing.TB, h func(q, m *dns.Msg)) *fake {
	f := &fake{h: h}
	pc, l := pair(t)
	f.addr = pc.LocalAddr().String()
	x := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		f.n.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		f.h(q, m)
		if m.Id == 0 && m.Rcode == 99 {
			return
		}
		if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
			m.Truncate(512)
		}
		_ = w.WriteMsg(m)
	})
	for _, s := range []*dns.Server{{PacketConn: pc, Handler: x}, {Listener: l, Handler: x}} {
		ready := make(chan struct{})
		s.NotifyStartedFunc = func() { close(ready) }
		go s.ActivateAndServe()
		<-ready
		f.srv = append(f.srv, s)
	}
	t.Cleanup(f.close)
	return f
}
func (f *fake) close() {
	for _, s := range f.srv {
		_ = s.Shutdown()
	}
	f.srv = nil
}
func rr(s string) dns.RR {
	r, err := dns.NewRR(s)
	if err != nil {
		panic(err)
	}
	return r
}
func normalAnswers(q, m *dns.Msg) {
	n := strings.ToLower(q.Question[0].Name)
	t := q.Question[0].Qtype
	switch {
	case strings.HasPrefix(n, "nix."):
		m.Rcode = dns.RcodeNameError
		m.Ns = []dns.RR{rr("example. 900 IN SOA a. b. 1 1 1 1 120")}
	case strings.HasPrefix(n, "cloak."):
		m.Answer = []dns.RR{rr(n + " 300 IN CNAME ads.tracker.example."), rr("ads.tracker.example. 60 IN A 192.0.2.9")}
	case strings.HasPrefix(n, "big.") && t == dns.TypeTXT:
		for i := range 40 {
			m.Answer = append(m.Answer, rr(fmt.Sprintf(`%s 60 IN TXT "%02d %s"`, n, i, strings.Repeat("x", 60))))
		}
	case t == dns.TypeA:
		m.Answer = []dns.RR{rr(n + " 100 IN A 192.0.2.1")}
	case t == dns.TypeAAAA:
		m.Answer = []dns.RR{rr(n + " 100 IN AAAA 2001:db8::1")}
	case t == dns.TypeHTTPS:
		m.Answer = []dns.RR{rr(n + ` 100 IN HTTPS 1 svc.tracker.example. alpn="h2"`)}
	case t == dns.TypePTR:
		m.Answer = []dns.RR{rr(n + " 100 IN PTR host.example.")}
	}
}

// server baut den Dienst ohne Windows-Teile mit den angegebenen Resolvern.
func server(t testing.TB, set func(c *Config), lists string, ups ...*fake) (*Server, string) {
	c := defaults()
	c.TTLMin, c.TTLMax = 0, 0 // die Tests rechnen mit den gelieferten TTL
	c.Lists = nil
	if set != nil {
		set(c)
	}
	c.fill()
	if err := c.check(); err != nil {
		t.Fatal(err)
	}
	res := newResolvers(func() []string { return nil })
	for i, f := range ups {
		u, err := upstream.AddressToUpstream("udp://"+f.addr, &upstream.Options{Logger: quiet, Timeout: 400 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		res.peers = append(res.peers, &peer{u: Upstream{ID: fmt.Sprint("u", i), Name: fmt.Sprint("U", i), Addr: "1.1.1." + fmt.Sprint(i+1), Policy: "none", On: true}, x: u})
	}
	res.c = c
	hits := &Hits{}
	dir := t.TempDir()
	s := newServer(c, res, newStore(dir, hits, c.Log, c.LogHours), hits)
	s.lists = newLists(dir, nil, func() *Config { return s.cfg.Load() }, hits, func() {})
	f := newFilter()
	if lists != "" {
		if err := f.load(List{ID: "l", Name: "L", Category: "ads"}, strings.NewReader(lists)); err != nil {
			t.Fatal(err)
		}
	}
	f.finish()
	s.lists.base = f
	s.lists.cur.Store(f.withRules(c.Rules, hits.of).withOwn(c.Own, c.BlockMode == "default").withWalls(c.Walls))
	pc, l := pair(t)
	at := pc.LocalAddr().String()
	pc.Close()
	l.Close()
	if err := s.start(at, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.stop)
	return s, s.listening()[0]
}
func ask(t *testing.T, addr, name string, typ uint16, tcp ...bool) *dns.Msg {
	t.Helper()
	c := &dns.Client{Timeout: 9 * time.Second}
	if len(tcp) > 0 {
		c.Net = "tcp"
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), typ)
	m, _, err := c.Exchange(q, addr)
	if err != nil {
		t.Fatal(name, err)
	}
	return m
}
func ip(m *dns.Msg) string {
	for _, a := range addrs(m) {
		return a.String()
	}
	return ""
}

func TestUpstreamADNotTrusted(t *testing.T) {
	t.Parallel()
	up := newFake(t, func(q, m *dns.Msg) { normalAnswers(q, m); m.AuthenticatedData = true })
	_, addr := server(t, nil, "", up)
	c := &dns.Client{Timeout: 2 * time.Second}
	q := new(dns.Msg)
	q.SetQuestion("ad.example.", dns.TypeA)
	q.SetEdns0(1232, true)
	q.AuthenticatedData = true
	for range 2 { // auch eine Antwort aus dem Cache darf keine ungeprüfte Bestätigung behaupten
		m, _, err := c.Exchange(q, addr)
		if err != nil {
			t.Fatal(err)
		}
		eq(t, m.Rcode, dns.RcodeSuccess)
		eq(t, m.AuthenticatedData, false)
	}
}

func TestParse(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"example.com": "0 example.com", "*.example.com": "2 example.com", "0.0.0.0 Example.COM": "1 example.com", "127.0.0.1\tads.example # x": "1 ads.example", "||example.com^": "1 example.com", "||example.com^|": "1 example.com", "@@||example.com^": "4 example.com", "@@||example.com^|": "4 example.com", "||müller.example^": "1 xn--mller-kva.example", "example.com.": "0 example.com", "||x.example^$important": "1 x.example", "||*.x.example^": "2 x.example", "0.0.0.0 a.example b.example": "1 a.example,1 b.example",
		"# x": "skip", "! x": "skip", "": "skip", "[Adblock Plus]": "skip", "## Apple": "skip", "###": "skip", "127.0.0.1 localhost": "idle", "::1 localhost": "idle",
		"@@||.x.example^$important": "4 x.example", "|| x.example^$important": "1 x.example", "0.0.0.0 aes-.x.example": "1 aes-.x.example", "x.example^$important": "1 x.example", ".x.example": "1 x.example", "##.ad": "unsupported",
		"example.com##.ad": "unsupported", "||example.com/ads.js": "unsupported", "||example.com^$third-party": "unsupported", "1.2.3.4": "unsupported", "||1.2.3.4^": "unsupported", "93.184.216.34 example.com": "unsupported", "@@||x.example^$dnstype=A": "unsupported", "/(a/": "unsupported",
		"foo bar": "invalid", "ex ample": "invalid", "-x.example": "invalid", "a..b": "invalid", "||*^": "invalid",
		"/^ad[0-9]+\\./": "re ^ad[0-9]+\\.", "^ad([0-9]*|x)[_.-]([^.[:space:]]+\\.){1,}": "re ^ad([0-9]*|x)[_.-]([^.[:space:]]+\\.){1,}", "||ads*.example.com^": `re (^|\.)ads.*\.example\.com$`,
	} {
		var got []string
		r := parseLine(in, func(d string, k int) { got = append(got, fmt.Sprint(k, " ", d)) }, func(s string, _ bool) bool {
			if s == "(a" {
				return false
			}
			got = append(got, "re "+s)
			return true
		})
		x := strings.Join(got, ",")
		if x == "" {
			x = map[parsed]string{skip: "skip", invalid: "invalid", unsupported: "unsupported", ok: "ok", idle: "idle"}[r]
		}
		eq(t, x, want, in)
	}
}
func TestFilter(t *testing.T) {
	t.Parallel()
	f := newFilter()
	_ = f.load(List{ID: "a", Category: "ads"}, strings.NewReader("||ads.example^\nexact.example\n*.wild.example\n||both.example^\n/^re[0-9]+\\.x$/\n@@||good.ads.example^\nexact.example\n"))
	_ = f.load(List{ID: "m", Category: "malware"}, strings.NewReader("0.0.0.0 both.example\n||bad.example^\n"))
	_ = f.load(List{ID: "k", Category: "tracking", Classify: true}, strings.NewReader("||ads.example^\n||only-kind.example^\n"))
	f.finish()
	eq(t, f.Count, 6, "Anzahl") // ads, exact, wild, both (mit Subdomains), re, bad
	eq(t, f.stats[0].Rules, 7)
	eq(t, f.stats[0].Used, 6)
	eq(t, f.stats[0].Repeated, 1)
	eq(t, f.stats[1].Unique, 1)
	g := f.withRules([]Rule{{ID: "1", Domain: "bad.example", Kind: "exact", Allow: true, On: true}, {ID: "2", Domain: "own.example", Kind: "wild", On: true}, {ID: "3", Domain: "off.example", Kind: "sub"}, {ID: "4", Domain: "gone.example", Kind: "sub", On: true, Until: 1}, {ID: "5", Domain: "^x[0-9]\\.r$", Kind: "regex", On: true}, {ID: "6", Domain: "x5.r", Kind: "exact", Allow: true, On: true}}, (&Hits{}).of)
	for n, want := range map[string]string{"ads.example": "list a tracking", "x.y.ads.example": "list a tracking", "good.ads.example": "list-allow a ", "nads.example": "  ", "exact.example": "list a ads", "sub.exact.example": "  ", "wild.example": "  ", "a.wild.example": "list a ads", "both.example": "list a malware", "sub.both.example": "list a malware", "re12.x": "list a ads", "only-kind.example": "  ", "bad.example": "user-allow  ", "sub.bad.example": "list m malware", "own.example": "  ", "a.own.example": "user-block  other", "off.example": "  ", "gone.example": "  ", "x1.r": "user-block  other", "x5.r": "user-allow  "} {
		v := g.Check(n, time.Now())
		eq(t, v.Reason+" "+v.List+" "+v.Cat, want, n)
	}
}
func TestCounts(t *testing.T) { // die Anzahl entspricht den Zeilen der Datei, der Rest steht daneben
	t.Parallel()
	in := "! Titel\n# Kommentar\n## Abschnitt\n\n127.0.0.1 localhost\na.example\na.example\n0.0.0.0 b.example c.example\n@@||d.example^$app=x.y\nkein name\n"
	f := newFilter()
	_ = f.load(List{ID: "a"}, strings.NewReader(in))
	eq(t, f.stats[0], listStat{Lines: 10, Rules: 7, Used: 3, Repeated: 1, Invalid: 1, Unsupported: 1})
	readme := "# uMatrix\nText dazu\n```\nyoutube.com ytimg.com image allow\nyoutube.com ytimg.com script allow\n* bad.example * block\nslack.com only.example css block\nshop.example 127.0.0.1 xhr allow\n```\n"
	_, err := validate([]byte(readme), true)
	eq(t, err, nil)
	for _, white := range []bool{true, false} {
		f = newFilter()
		_ = f.load(List{ID: "a", Allow: white}, strings.NewReader(readme))
		_ = f.load(List{ID: "b"}, strings.NewReader("||ytimg.com^\n"))
		f.finish()
		eq(t, f.Check("i.ytimg.com", time.Now()).Blocked, !white)
		eq(t, f.Check("x.bad.example", time.Now()).Blocked, !white)
		eq(t, f.Check("only.example", time.Now()).Reason, "")
	}
}
func TestManyLists(t *testing.T) { // beliebig viele Listen; auch hinter der 64. und 128. zählt jede richtig
	t.Parallel()
	c, f := defaults(), newFilter()
	for i := range 300 {
		l := List{ID: fmt.Sprint("l", i), Name: "L", URL: "https://x.example/" + fmt.Sprint(i), Category: "ads", On: true, Allow: i == 299}
		if i == 200 {
			l.Category = "malware"
		}
		c.Lists = append(c.Lists, l)
		text := fmt.Sprintf("||only%d.example^\n||all.example^\n", i)
		if i == 200 || i == 299 {
			text = fmt.Sprintf("||only%d.example^\n||pair.example^\n", i)
		}
		if i == 70 {
			text += "||bad.example^\n"
		}
		if i == 200 {
			text += "||bad.example^\n/^re[0-9]\\.x$/\n"
		}
		_ = f.load(l, strings.NewReader(text))
	}
	eq(t, c.check(), nil)
	f.finish()
	for n, want := range map[string]string{"only3.example": "list l3 ads", "only64.example": "list l64 ads", "x.only298.example": "list l298 ads", "only299.example": "list-allow l299 ", "pair.example": "list-allow l299 ", "all.example": "list l0 ads", "bad.example": "list l70 malware", "re1.x": "list l200 malware", "none.example": "  "} {
		v := f.Check(n, time.Now())
		eq(t, v.Reason+" "+v.List+" "+v.Cat, want, n)
	}
	eq(t, f.Count, 299+3+1) // jede eigene, dazu all, pair, bad und der Ausdruck
	sum := 0
	for _, s := range f.stats {
		sum += s.Share
	}
	eq(t, sum, f.Count, "jede Regel gehört zu genau einer Liste")
	eq(t, f.stats[70].Unique, 1)
	eq(t, f.stats[200].Unique, 3) // dazu der Ausdruck; pair sperrt nur sie
}
func TestStrict(t *testing.T) { // kein Programm mit eigenem DNS am Filter vorbei
	t.Parallel()
	for n, want := range map[string]bool{"dns.google": true, "x.dns.google": true, "google": false, "www.google.com": false, "chrome.cloudflare-dns.com": true, "cloudflare.com": false, "firefox.dns.nextdns.io": true, "nextdns.io": false, "dns10.quad9.net": true, "quad9.net": false, canary: true, "": false} {
		eq(t, ownDNS(n), want, n)
	}
	for _, x := range strictAddrs() {
		a, err := netip.ParseAddr(x)
		eq(t, err == nil && !a.IsPrivate() && a.IsGlobalUnicast(), true, x)
	}
	up := newFake(t, normalAnswers)
	s, a := server(t, nil, "", up)
	n := up.n.Load()
	for _, x := range []string{canary, "dns.google", "mozilla.cloudflare-dns.com"} {
		eq(t, ask(t, a, x, dns.TypeA).Rcode, dns.RcodeNameError, x)
	}
	eq(t, up.n.Load(), n)
	c := *s.cfg.Load()
	c.PauseUntil = -1
	s.cfg.Store(&c)
	eq(t, ask(t, a, canary, dns.TypeA).Rcode, dns.RcodeNameError, "auch in der Pause")
	ask(t, a, "dns.google", dns.TypeA)
	eq(t, up.n.Load(), n+1, "in der Pause frei")
	d := c
	d.PauseUntil, d.Strict = 0, false
	s.cfg.Store(&d)
	ask(t, a, "dns.quad9.net", dns.TypeA)
	eq(t, up.n.Load(), n+2, "abgeschaltet")
	c.PauseUntil = 0
	if _, no := strict(&c, "dns.google", true, func() Verdict { return Verdict{Reason: "user-allow"} }); no {
		t.Fatal("Whitelist geht vor")
	}
}
func TestProtocol(t *testing.T) {
	t.Parallel()
	up := newFake(t, normalAnswers)
	s, a := server(t, nil, "||ads.example^\n||tracker.example^\n", up)
	eq(t, ip(ask(t, a, "www.Example.com", dns.TypeA)), "192.0.2.1")
	eq(t, ip(ask(t, a, "www.example.com", dns.TypeAAAA)), "2001:db8::1")
	eq(t, len(ask(t, a, "1.2.0.192.in-addr.arpa", dns.TypePTR).Answer), 1)
	eq(t, ask(t, a, "nix.example.com", dns.TypeA).Rcode, dns.RcodeNameError)
	m := ask(t, a, "big.example.com", dns.TypeTXT)
	eq(t, m.Truncated, true)
	m = ask(t, a, "big.example.com", dns.TypeTXT, true)
	eq(t, len(m.Answer), 40)
	m = ask(t, a, "example.com", dns.TypeANY)
	eq(t, m.Answer[0].Header().Rrtype, dns.TypeHINFO)
	eq(t, ask(t, a, "example.com", dns.TypeAXFR, true).Rcode, dns.RcodeRefused)
	// gesperrt: Nullantwort, andere Arten leer, nie als geprüft gekennzeichnet
	n := up.n.Load()
	m = ask(t, a, "x.ads.example", dns.TypeA)
	eq(t, ip(m), "0.0.0.0")
	eq(t, m.AuthenticatedData, false)
	eq(t, ip(ask(t, a, "ads.example", dns.TypeAAAA)), "::")
	m = ask(t, a, "ads.example", dns.TypeTXT)
	eq(t, len(m.Answer)+m.Rcode, 0)
	eq(t, up.n.Load(), n, "gesperrte Namen gehen nicht hinaus")
	eq(t, ip(ask(t, a, "cloak.shop.example", dns.TypeA)), "0.0.0.0", "Alias")
	eq(t, len(ask(t, a, "web.example.com", dns.TypeHTTPS).Answer), 0, "HTTPS-Ziel")
	for _, x := range []string{"foo.local", "fritz.box", "nas", "3.1.168.192.in-addr.arpa", "9.20.172.in-addr.arpa", "a.onion", "x.test"} {
		n = up.n.Load()
		eq(t, ask(t, a, x, dns.TypeA).Rcode, dns.RcodeNameError, x)
		eq(t, up.n.Load(), n, x, "verlässt das Haus nicht")
	}
	eq(t, ip(ask(t, a, "localhost", dns.TypeA)), "127.0.0.1")
	r, total := s.store.find(Query{Result: "blocked", Limit: 50})
	eq(t, total, 5)
	eq(t, r[1].Via, "ads.tracker.example")
	sum := s.store.summary(1, time.Now())
	eq(t, sum.Sum.Blocked, 5)
	eq(t, sum.Cats["ads"], 5)
	_, all := s.store.find(Query{Limit: 1})
	eq(t, sum.Sum.Total, all, "jede Anfrage einmal")
	// kaputte und fremde Pakete
	c, _ := net.Dial("udp", a)
	defer c.Close()
	for _, b := range [][]byte{{1}, make([]byte, 12), []byte(strings.Repeat("\xff", 40)), {0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}} {
		_, _ = c.Write(b)
	}
	eq(t, ip(ask(t, a, "danach.example.com", dns.TypeA)), "192.0.2.1")
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.Opcode = dns.OpcodeUpdate
	x, _, err := new(dns.Client).Exchange(q, a)
	if err != nil || x.Rcode != dns.RcodeNotImplemented {
		t.Fatal(x, err)
	}
}
func TestBlockModes(t *testing.T) {
	t.Parallel()
	up := newFake(t, normalAnswers)
	for mode, rc := range map[string]int{"nxdomain": dns.RcodeNameError, "refused": dns.RcodeRefused, "zero": 0} {
		_, a := server(t, func(c *Config) { c.BlockMode = mode }, "||ads.example^", up)
		eq(t, ask(t, a, "ads.example", dns.TypeA).Rcode, rc, mode)
	}
	s, a := server(t, func(c *Config) { c.PauseUntil = -1 }, "||ads.example^", up)
	eq(t, ip(ask(t, a, "ads.example", dns.TypeA)), "192.0.2.1", "Pause")
	c := s.cfg.Load().clone()
	c.PauseUntil = 0
	s.cfg.Store(c)
	eq(t, ip(ask(t, a, "ads.example", dns.TypeA)), "0.0.0.0", "nach der Pause trotz Cache")
}
func TestRewrite(t *testing.T) {
	t.Parallel()
	up := newFake(t, normalAnswers)
	_, a := server(t, func(c *Config) {
		c.SafeSearch = true
		c.Rewrites = []Rewrite{{ID: "a", Domain: "nas.example", Type: "A", Value: "192.168.1.9", On: true}, {ID: "b", Domain: "*.nas.example", Type: "CNAME", Value: "nas.example", On: true}, {ID: "c", Domain: "l1.example", Type: "CNAME", Value: "l2.example", On: true}, {ID: "d", Domain: "l2.example", Type: "CNAME", Value: "l1.example", On: true}, {ID: "e", Domain: "to-ads.example", Type: "CNAME", Value: "ads.example", On: true}, {ID: "f", Domain: "off.example", Type: "A", Value: "192.0.2.77", TTL: 5}}
	}, "||ads.example^\n||nas.example^", up)
	eq(t, ip(ask(t, a, "nas.example", dns.TypeA)), "192.168.1.9", "vor den Filtern")
	eq(t, len(ask(t, a, "nas.example", dns.TypeAAAA).Answer), 0)
	m := ask(t, a, "x.nas.example", dns.TypeA)
	eq(t, len(m.Answer), 2)
	eq(t, ask(t, a, "l1.example", dns.TypeA).Rcode, dns.RcodeServerFailure, "Schleife")
	eq(t, ip(ask(t, a, "to-ads.example", dns.TypeA)), "0.0.0.0", "Ziel wird geprüft")
	eq(t, ip(ask(t, a, "off.example", dns.TypeA)), "192.0.2.1")
	m = ask(t, a, "www.google.de", dns.TypeA)
	eq(t, m.Answer[0].(*dns.CNAME).Target, "forcesafesearch.google.com.")
	eq(t, safeSearch("maps.google.com")+safeSearch("google.evil.example")+safeSearch("www.google.com.evil"), "")
}
func TestFailover(t *testing.T) {
	t.Parallel()
	good, other := newFake(t, normalAnswers), newFake(t, func(q, m *dns.Msg) { m.Answer = []dns.RR{rr(q.Question[0].Name + " 60 IN A 192.0.2.2")} })
	silent := newFake(t, func(q, m *dns.Msg) { m.Id, m.Rcode = 0, 99 })
	_, a := server(t, nil, "", silent, other)
	eq(t, ip(ask(t, a, "a.example", dns.TypeA)), "192.0.2.2", "Ausfall")
	_, a = server(t, nil, "", good, other)
	n := other.n.Load()
	eq(t, ask(t, a, "nix.example", dns.TypeA).Rcode, dns.RcodeNameError)
	eq(t, other.n.Load(), n, "NXDOMAIN ist eine Antwort")
	_, a = server(t, func(c *Config) { c.Failover = false }, "", silent, other)
	eq(t, ask(t, a, "a.example", dns.TypeA).Rcode, dns.RcodeServerFailure, "ohne Ersatz")
	bogus := newFake(t, func(q, m *dns.Msg) {
		m.Rcode = dns.RcodeServerFailure
		m.SetEdns0(1232, false)
		m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: 6}}
	})
	_, a = server(t, nil, "", bogus, other)
	eq(t, ask(t, a, "a.example", dns.TypeA).Rcode, dns.RcodeServerFailure, "gescheiterte DNSSEC-Prüfung wird nicht umgangen")
	broken := newFake(t, func(q, m *dns.Msg) { m.Rcode = dns.RcodeServerFailure })
	_, a = server(t, nil, "", broken, other)
	eq(t, ip(ask(t, a, "a.example", dns.TypeA)), "192.0.2.2", "SERVFAIL ohne Grund")
	slow := newFake(t, func(q, m *dns.Msg) { time.Sleep(200 * time.Millisecond); normalAnswers(q, m) })
	s, a := server(t, func(c *Config) { c.Strategy = "parallel" }, "", slow, other)
	eq(t, ip(ask(t, a, "a.example", dns.TypeA)), "192.0.2.2", "der schnellere gewinnt")
	eq(t, s.res.peers[0].samples(), 0, "Abbruch zählt nicht als Fehler")
	s, a = server(t, func(c *Config) { c.Strategy = "auto" }, "", slow, other)
	for i := range 40 {
		ask(t, a, fmt.Sprintf("n%d.example", i), dns.TypeA)
	}
	if x, y := s.res.peers[0].samples(), s.res.peers[1].samples(); x > 15 || y < 25 {
		t.Fatal("Automatik", x, y)
	}
	s, a = server(t, func(c *Config) { c.Strategy = "balance" }, "", good, other)
	for i := range 40 {
		ask(t, a, fmt.Sprintf("n%d.example", i), dns.TypeA)
	}
	if x, y := s.res.peers[0].samples(), s.res.peers[1].samples(); x < 3 || y < 3 {
		t.Fatal("Verteilung", x, y)
	}
}
func TestPolicyMix(t *testing.T) {
	t.Parallel()
	r := newResolvers(func() []string { return []string{"192.168.1.1"} })
	mk := func(ad, po string) *peer { return &peer{u: Upstream{ID: ad, Name: ad, Addr: ad, Policy: po, On: true}} }
	r.peers = []*peer{mk("https://a.example/", "security"), mk("https://b.example/", "none"), mk("9.9.9.9", "security"), mk("tls://c.example", "security")}
	names := func() (s string) {
		for _, p := range r.eligible() {
			s += p.u.Addr + " "
		}
		return
	}
	eq(t, names(), "https://a.example/ tls://c.example ")
	r.c.Mix = true
	eq(t, names(), "https://a.example/ https://b.example/ tls://c.example ", "nie heimlich Klartext")
	r.c.Custom = false
	eq(t, names(), "dhcp ")
}
func TestEncryptedNeverDowngrades(t *testing.T) {
	t.Parallel()
	// DoT mit unbekanntem Zertifikat: keine Antwort, auch kein Ausweg über Klartext
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"dot.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	var got atomic.Int64
	srv := &dns.Server{Listener: l, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		got.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		normalAnswers(q, m)
		_ = w.WriteMsg(m)
	})}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	plain := newFake(t, normalAnswers)
	s, a := server(t, nil, "", plain)
	pool := x509.NewCertPool()
	c, _ := x509.ParseCertificate(der)
	for _, tc := range []struct {
		host string
		root *x509.CertPool
		rc   int
	}{{"dot.example", nil, dns.RcodeServerFailure}, {"falsch.example", pool, dns.RcodeServerFailure}, {"dot.example", pool, 0}} {
		pool.AddCert(c)
		x, err := upstream.AddressToUpstream("tls://"+tc.host+":"+port, &upstream.Options{Logger: quiet, Timeout: time.Second, RootCAs: tc.root, Bootstrap: upstream.StaticResolver{netip.MustParseAddr("127.0.0.1")}})
		if err != nil {
			t.Fatal(err)
		}
		s.res.peers = append([]*peer{{u: Upstream{ID: "e", Name: "E", Addr: "tls://" + tc.host, Policy: "none", On: true}, x: x}}, s.res.peers[len(s.res.peers)-1])
		n := plain.n.Load()
		eq(t, ask(t, a, randomID()+".example.com", dns.TypeA).Rcode, tc.rc, tc.host, tc.root != nil)
		eq(t, plain.n.Load(), n, "Klartext")
	}
	eq(t, got.Load(), int64(1))
}
func TestCache(t *testing.T) {
	t.Parallel()
	c := newCache(1 << 20)
	now := time.Now()
	k := cacheKey{"a.example", dns.TypeA, false, false}
	mk := func(rrs ...string) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("a.example.", dns.TypeA)
		m.Response = true
		for _, x := range rrs {
			if r := rr(x); r.Header().Rrtype == dns.TypeSOA {
				m.Ns = append(m.Ns, r)
			} else {
				m.Answer = append(m.Answer, r)
			}
		}
		return m
	}
	c.put(k, mk("a.example. 100 IN A 192.0.2.1"), "U", now, false)
	h := c.get(k, now.Add(40*time.Second), 0)
	eq(t, h.msg.Answer[0].Header().Ttl, uint32(60))
	eq(t, c.get(cacheKey{"a.example", dns.TypeA, true, false}, now, 0) == nil, true, "DNSSEC getrennt")
	eq(t, c.get(k, now.Add(101*time.Second), 0) == nil, true, "abgelaufen")
	h = c.get(k, now.Add(101*time.Second), time.Hour)
	eq(t, h.stale, true)
	eq(t, h.msg.Answer[0].Header().Ttl, uint32(30))
	eq(t, c.get(k, now.Add(2*time.Hour), time.Hour) == nil, true)
	neg := mk("example. 900 IN SOA a. b. 1 1 1 1 120")
	neg.Rcode = dns.RcodeNameError
	eq(t, ttlOf(neg), 120*time.Second)
	eq(t, ttlOf(mk()), time.Duration(0), "leer ohne SOA")
	bad := mk()
	bad.Rcode = dns.RcodeServerFailure
	eq(t, ttlOf(bad), time.Duration(0))
	// Erneuern nur bei häufigen Einträgen kurz vor Ablauf, und nur einmal
	c.put(k, mk("a.example. 100 IN A 192.0.2.1"), "U", now, false)
	eq(t, c.get(k, now.Add(95*time.Second), 0).prefetch, false, "selten")
	c.get(k, now.Add(10*time.Second), 0)
	eq(t, c.get(k, now.Add(50*time.Second), 0).prefetch, false, "zu früh")
	eq(t, c.get(k, now.Add(95*time.Second), 0).prefetch, true)
	eq(t, c.get(k, now.Add(96*time.Second), 0).prefetch, false, "läuft schon")
	c.put(k, mk("a.example. 100 IN A 192.0.2.2"), "U", now.Add(97*time.Second), true)
	eq(t, c.get(k, now.Add(98*time.Second), 0).fresh, true)
	for i := range 20000 {
		c.put(cacheKey{fmt.Sprintf("n%d.example", i), dns.TypeA, false, false}, mk("a.example. 100 IN A 192.0.2.1"), "U", now, false)
	}
	if n, size := c.state(); size > 1<<20 || n < 1000 {
		t.Fatal(n, size)
	}
}
func TestPrefetchAndSharing(t *testing.T) {
	t.Parallel()
	up := newFake(t, func(q, m *dns.Msg) {
		time.Sleep(100 * time.Millisecond)
		m.Answer = []dns.RR{rr(q.Question[0].Name + " 30 IN A 192.0.2.1")}
	})
	s, a := server(t, nil, "", up)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go s.prefetcher(ctx)
	ch := make(chan bool)
	for range 20 {
		go func() { ask(t, a, "same.example", dns.TypeA); ch <- true }()
	}
	for range 20 {
		<-ch
	}
	eq(t, up.n.Load(), int64(1), "gleiche Fragen teilen sich eine Anfrage")
	k := cacheKey{"same.example", dns.TypeA, false, false}
	s.cache.mu.Lock()
	s.cache.m[k].at = time.Now().Add(-28 * time.Second)
	s.cache.m[k].hits = 5
	s.cache.mu.Unlock()
	t0 := time.Now()
	ask(t, a, "same.example", dns.TypeA)
	if d := time.Since(t0); d > 80*time.Millisecond {
		t.Fatal("Antwort wartet auf die Erneuerung", d)
	}
	time.Sleep(400 * time.Millisecond)
	eq(t, up.n.Load(), int64(2))
	sum := s.store.summary(1, time.Now())
	eq(t, sum.Sum.Total, 21)
	eq(t, sum.Sum.Pre, 1, "getrennt gezählt")
	eq(t, ask(t, a, "same.example", dns.TypeA).Answer[0].Header().Ttl > 25, true)
}
func TestLists(t *testing.T) {
	t.Parallel()
	var body, etag string
	code, hits := 200, 0
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path == "/umleitung" {
			http.Redirect(w, r, "https://127.0.0.1:1/x", 302)
			return
		}
		if etag != "" && r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(304)
			return
		}
		w.Header().Set("ETag", etag)
		w.WriteHeader(code)
		fmt.Fprint(w, body)
	}))
	defer web.Close()
	c := defaults()
	li := List{ID: "x", Name: "X", URL: web.URL, Category: "ads", On: true}
	c.Lists = []List{li}
	dir := t.TempDir()
	d := &net.Dialer{}
	l := newLists(dir, d.DialContext, func() *Config { return c }, &Hits{}, func() {})
	l.open = true
	blocked := func(n string) bool { return l.cur.Load().Check(n, time.Now()).Blocked }
	ctx := context.Background()
	body, etag = "||one.example^\n", `"1"`
	l.update(ctx, nil, false)
	eq(t, blocked("one.example"), true)
	l.update(ctx, nil, false)
	eq(t, hits, 1, "noch nicht fällig")
	l.update(ctx, map[string]bool{"x": true}, false)
	eq(t, l.meta["x"].Error, "", "304")
	for _, bad := range []string{"", "<!DOCTYPE html><p>weg", "# nur Kommentar\n", strings.Repeat("kaputt kaputt\n", 50) + "gut.example\n"} {
		body, etag = bad, `"2"`
		l.update(ctx, nil, true)
		eq(t, blocked("one.example"), true, "letzter guter Stand bleibt")
		eq(t, l.meta["x"].Error != "", true, bad)
	}
	body, code = "||three.example^\n", 500
	l.update(ctx, nil, true)
	eq(t, blocked("one.example"), true)
	body, code, etag = "||two.example^\n||two.example^\n", 200, `"3"`
	l.update(ctx, nil, true)
	eq(t, blocked("two.example") && !blocked("one.example"), true)
	n := newLists(dir, nil, func() *Config { return c }, &Hits{}, func() {}) // Neustart ohne Netz
	n.rebuild()
	eq(t, n.cur.Load().Check("two.example", time.Now()).Blocked, true)
	eq(t, n.bytes(), int64(len(body)))
	l.client.Transport.(*http.Transport).DialContext = (&net.Dialer{Control: publicOnly}).DialContext
	_, err := l.fetch(ctx, List{ID: "y", URL: "http://127.0.0.1:1/"})
	eq(t, err != nil && strings.Contains(err.Error(), "not public"), true, err)
	for a, want := range map[string]bool{"1.1.1.1": true, "192.168.0.1": false, "127.0.0.1": false, "169.254.1.1": false, "100.64.1.1": false, "::1": false, "fe80::1": false, "fd00::1": false, "2606:4700::1": true, "::ffff:10.0.0.1": false, "0.1.2.3": false} {
		eq(t, public(netip.MustParseAddr(a)), want, a)
	}
	_, err = l.importText("own-1", "||mine.example^", false)
	eq(t, err, nil)
	_, err = l.importText("own-2", "", false)
	eq(t, err != nil, true)
	c.Lists = []List{li}
	l.clean()
	_, err = os.Stat(l.file("own-1"))
	eq(t, errors.Is(err, os.ErrNotExist), true)
}
func TestConfig(t *testing.T) {
	t.Parallel()
	good := func(f func(c *Config)) error { c := defaults(); f(c); return c.check() }
	for _, a := range []string{"1.1.1.1", "1.1.1.1:5353", "[2606:4700:4700::1111]:53", "2606:4700:4700::1111", "tcp://1.1.1.1", "tls://dns.example", "quic://dns.example:8853", "https://dns.example/dns-query", "h3://dns.example/dns-query", "dhcp", "sdns://AgcAAAAAAAAABzEuMC4wLjEAEmRucy5jbG91ZGZsYXJlLmNvbQovZG5zLXF1ZXJ5"} {
		eq(t, good(func(c *Config) { c.Upstreams = []Upstream{{ID: "a", Name: "A", Addr: a, Policy: "none"}} }), nil, a)
	}
	for _, a := range []string{"", "127.0.0.1", "::1", "0.0.0.0", "dns.example", "ftp://x.example", "https://", "tls://x.example/path", "https://u:p@x.example/", "sdns://kaputt", "1.1.1.1:x", "tls://localhost"} {
		eq(t, good(func(c *Config) { c.Upstreams = []Upstream{{ID: "a", Name: "A", Addr: a, Policy: "none"}} }) != nil, true, a)
	}
	eq(t, good(func(c *Config) {
		c.Upstreams = []Upstream{{ID: "a", Name: "A", Addr: "1.1.1.1", Policy: "none"}, {ID: "b", Name: "B", Addr: "1.1.1.1", Policy: "none"}}
	}).(*Fail).Code, "duplicate")
	eq(t, good(func(c *Config) { c.Lists = []List{{ID: "../x", Name: "X", Category: "ads"}} }) != nil, true, "Pfad im Namen")
	eq(t, good(func(c *Config) { c.Lists = []List{{ID: "x", Name: "X", Category: "ads", URL: "http://x.example/"}} }) != nil, true, "nur https")
	eq(t, good(func(c *Config) { c.Rules = []Rule{{ID: "r", Domain: "1.2.3.4", Kind: "exact"}} }) != nil, true)
	eq(t, good(func(c *Config) { c.Rules = []Rule{{ID: "r", Domain: "(", Kind: "regex"}} }) != nil, true)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "adblock"+ext), []byte("{kaputt"), 0o600)
	_, err := loadConfig(dir)
	eq(t, err != nil, true)
	_, err = os.Stat(filepath.Join(dir, "adblock.defekt"+ext))
	eq(t, err, nil, "nichts geht verloren")
	for _, p := range providers {
		for _, a := range append([]string{p.DoH, p.DoT, p.DoQ}, append(p.V4, p.V6...)...) {
			if a != "" {
				u := Upstream{ID: p.ID, Name: p.Name, Addr: a, Bootstrap: append(p.V4, p.V6...), Policy: p.Policy}
				eq(t, u.check(), nil, a)
			}
		}
	}
}
func TestMinisign(t *testing.T) {
	t.Parallel()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	id := []byte("12345678")
	key := base64.StdEncoding.EncodeToString(append(append([]byte("Ed"), id...), pub...))
	data := []byte("## a\nsdns://AgcAAAAAAAAABzEuMC4wLjEAEmRucy5jbG91ZGZsYXJlLmNvbQovZG5zLXF1ZXJ5\n\n## b\nsdns://kaputt\n")
	h := blake2b.Sum512(data)
	sig := ed25519.Sign(priv, h[:])
	g := ed25519.Sign(priv, append(append([]byte{}, sig...), "zeit"...))
	file := func(c string) []byte {
		return []byte("untrusted comment: x\n" + base64.StdEncoding.EncodeToString(append(append([]byte("ED"), id...), sig...)) + "\ntrusted comment: " + c + "\n" + base64.StdEncoding.EncodeToString(g) + "\n")
	}
	eq(t, verifyMinisign(key, data, file("zeit")), nil)
	eq(t, verifyMinisign(key, append(data, ' '), file("zeit")) != nil, true)
	eq(t, verifyMinisign(key, data, file("andere")) != nil, true)
	eq(t, verifyMinisign(catalogKey, data, file("zeit")) != nil, true)
	eq(t, len(parseCatalog(data)), 1)
}
func TestSwitcher(t *testing.T) {
	reg := map[string]string{"A4": "", "A6": "", "B4": "9.9.9.9", "B6": "", "V4": "10.8.0.1"}
	six := map[bool]string{false: "4", true: "6"}
	failOn := ""
	oldGet, oldSet := getDNS, setDNS
	defer func() { getDNS, setDNS = oldGet, oldSet }()
	getDNS = func(g string, s bool) (string, error) { return reg[g+six[s]], nil }
	setDNS = func(g string, _ uint32, s bool, v []string) error {
		if g+six[s] == failOn && len(v) > 0 {
			return errors.New("nein")
		}
		reg[g+six[s]] = strings.Join(v, ",")
		return nil
	}
	l := []Adapter{{GUID: "A", Up: true, Gateway: true, V6: true, DNS: []string{"192.168.1.1", "127.0.0.1"}}, {GUID: "B", Up: true, Gateway: true, DNS: []string{"9.9.9.9"}}, {GUID: "V", Up: true, Gateway: true, Virtual: true}, {GUID: "D"}}
	dir := t.TempDir()
	mk := func() *Switcher {
		s := newSwitcher(dir)
		s.list = func() ([]Adapter, error) { return l, nil }
		return s
	}
	s := mk()
	eq(t, s.apply(nil, "127.0.0.1", "::1", false), nil)
	eq(t, reg["A4"]+reg["A6"]+reg["B4"]+reg["B6"]+reg["V4"], "127.0.0.1::1127.0.0.110.8.0.1", "VPN bleibt")
	srv, _ := s.local(l)
	eq(t, strings.Join(srv, " "), "192.168.1.1 9.9.9.9")
	s = mk() // Absturz: ein neuer Prozess stellt aus dem Protokoll wieder her
	eq(t, s.restore(), nil)
	eq(t, reg["A4"]+reg["A6"]+"|"+reg["B4"], "|9.9.9.9")
	eq(t, len(mk().own), 0)
	eq(t, s.apply(nil, "127.0.0.1", "::1", false), nil)
	reg["B4"] = "8.8.8.8" // jemand anders ändert
	eq(t, s.apply(nil, "127.0.0.1", "::1", true), nil)
	eq(t, reg["B4"], "8.8.8.8", "fremde Änderung bleibt")
	eq(t, len(s.Foreign), 1)
	eq(t, s.restore(), nil)
	eq(t, reg["B4"], "8.8.8.8")
	failOn = "B4"
	eq(t, s.apply(nil, "127.0.0.1", "::1", false) != nil, true)
	eq(t, reg["A4"]+reg["A6"]+"|"+reg["B4"], "|8.8.8.8", "ein Fehler macht alles rückgängig")
	eq(t, len(mk().own), 0)
	eq(t, len(wanted(l, []string{"V"})), 1, "VPN nur auf Wunsch")
}
func TestLanAccess(t *testing.T) {
	t.Parallel()
	s, _ := server(t, nil, "")
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	now := time.Now()
	for a, want := range map[string]bool{"127.0.0.1": true, "192.168.1.5": true, "192.168.2.5": false, "8.8.8.8": false} {
		eq(t, s.allowedClient(netip.MustParseAddr(a), lan, now), want, a)
	}
	eq(t, s.allowedClient(netip.MustParseAddr("192.168.1.5"), nil, now), false)
	n := 0
	for range 500 {
		if s.allowedClient(netip.MustParseAddr("192.168.1.7"), lan, now) {
			n++
		}
	}
	eq(t, n, 100, "Begrenzung")
}
func TestStore(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	h := &Hits{}
	s := newStore(dir, h, true, 24)
	now := time.Now()
	for i := range 1000 {
		s.add(&Entry{T: now.UnixMilli(), Name: fmt.Sprintf("d%d.example", i%10), Result: "allowed", Ms: float64(i%100) + 1, App: "a.exe"}, now, true, false)
	}
	h.of("r").Store(7)
	r := s.summary(24, now)
	if r.Median < 47 || r.Median > 54 || r.P95 < 90 || r.P95 > 101 {
		t.Fatal(r.Median, r.P95)
	}
	eq(t, r.Domains, 10)
	eq(t, r.Apps[0].N, 1000)
	s.flush(now, true)
	s.save()
	g := &Hits{}
	s = newStore(dir, g, true, 24)
	_, n := s.find(Query{Limit: 1})
	eq(t, n, 1000)
	eq(t, s.summary(1, now).Sum.Total, 1000)
	eq(t, g.of("r").Load(), int64(7))
	s.settings(false, 24)
	f, _ := filepath.Glob(filepath.Join(dir, "log", "*"))
	eq(t, len(f), 0, "Verlauf aus löscht ihn")
	s.add(&Entry{T: now.UnixMilli(), Name: "x", Result: "blocked", Cat: "ads"}, now, false, false)
	_, n = s.find(Query{Limit: 1})
	eq(t, n, 0)
	eq(t, s.summary(1, now).Sum.Blocked, 1)
	s.clear(true)
	eq(t, s.summary(1, now).Sum.Total, 0)
	eq(t, s.summary(1, now).Median, -1.)
}

// Größe und Tempo mit vielen Regeln; Ergebnisse stehen in der Ausgabe von go test -v.
func TestScale(t *testing.T) {
	for _, n := range []int{100000, 300000, 1000000} {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "||srv%d.ads%d.example-%d.com^\n", i, i%977, i%50021)
		}
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		t0 := time.Now()
		f := newFilter()
		_ = f.load(List{ID: "x", Category: "ads"}, strings.NewReader(b.String()))
		f.finish()
		f = f.withRules(nil, (&Hits{}).of)
		build := time.Since(t0)
		text := b.Len()
		b.Reset()
		runtime.GC()
		runtime.ReadMemStats(&m1)
		eq(t, f.Count, n)
		t0 = time.Now()
		now := t0
		for i := range 200000 {
			k := i * 7 % n
			if v := f.Check(fmt.Sprintf("a.srv%d.ads%d.example-%d.com", k, k%977, k%50021), now); !v.Blocked {
				t.Fatal(k)
			}
			if f.Check("www.nicht-gelistet.example.org", now).Blocked {
				t.Fatal()
			}
		}
		t.Logf("%d Regeln: Text %d MB, bauen %v, Speicher %.1f MB, je Prüfung %v", n, text>>20, build.Round(time.Millisecond), float64(int64(m1.HeapAlloc)-int64(m0.HeapAlloc)+int64(text))/1e6, time.Since(t0)/400000)
		runtime.KeepAlive(f)
	}
}

// Whitelist-Listen erlauben jede Zeile und schlagen Sperrlisten und die eigene Blacklist. Ausnahmen (@@) in Sperrlisten tun das nicht.
func TestAllowLists(t *testing.T) {
	t.Parallel()
	f := newFilter()
	_ = f.load(List{ID: "b", Category: "ads"}, strings.NewReader("||ads.example^\n||tief.example^\nx1.example\n@@||nur-ausnahme.example^\n@@|gut.ads.example^\n"))
	_ = f.load(List{ID: "w", Category: "other", Allow: true, Classify: true}, strings.NewReader("gut.ads.example\n||tief.example^\n0.0.0.0 x1.example\n/^frei[0-9]\\.ads\\.example$/\n@@||auch.ads.example^\n"))
	f.finish()
	eq(t, f.Count, 3, "nur Sperrregeln zählen")
	n := f.withRules([]Rule{{ID: "r", Domain: "gut.ads.example", Kind: "exact", On: true}}, (&Hits{}).of)
	for d, want := range map[string]bool{"ads.example": true, "gut.ads.example": false, "x.gut.ads.example": true, "a.tief.example": false, "x1.example": false, "frei1.ads.example": false, "auch.ads.example": false} {
		v := f.Check(d, time.Now())
		eq(t, v.Blocked, want, d)
		if !want {
			eq(t, v.Reason+v.List, "list-alloww", d)
		}
	}
	v := n.Check("gut.ads.example", time.Now())
	eq(t, v.Reason+v.List, "list-alloww", "Whitelist schlägt eigene Blacklist")
	n = f.withRules([]Rule{{ID: "r", Domain: "nur-ausnahme.example", Kind: "sub", On: true}, {ID: "s", Domain: "beides.example", Kind: "exact", On: true}, {ID: "t", Domain: "beides.example", Kind: "sub", Allow: true, On: true}}, (&Hits{}).of)
	eq(t, n.Check("nur-ausnahme.example", time.Now()).Reason, "user-block")
	eq(t, n.Check("beides.example", time.Now()).Reason, "user-allow")
}

// Eine neue Adresse wird sofort geladen, auch wenn der nächste Termin erst morgen wäre oder die alte Adresse Fehler brachte.
func TestListMoved(t *testing.T) {
	t.Parallel()
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/weg" {
			w.WriteHeader(404)
			return
		}
		fmt.Fprintf(w, "||%s.example^\n", r.URL.Path[1:])
	}))
	defer web.Close()
	c := defaults()
	l := newLists(t.TempDir(), (&net.Dialer{}).DialContext, func() *Config { return c }, &Hits{}, func() {})
	l.open = true
	for _, x := range []struct{ path, want string }{{"/eins", "eins"}, {"/zwei", "zwei"}, {"/weg", "zwei"}, {"/drei", "drei"}} {
		old := c.Lists
		if len(old) > 1 {
			old = nil
		}
		now := []List{{ID: "x", Name: "X", URL: web.URL + x.path, Category: "ads", On: true}}
		c.Lists = now
		l.moved(old, now)
		l.update(context.Background(), nil, false)
		eq(t, l.cur.Load().Check(x.want+".example", time.Now()).Blocked, true, x.path)
	}
}

// stub antwortet nach einer Pause oder mit einem Fehler.
type stub struct {
	name string
	wait time.Duration
	err  error
	n    atomic.Int64
}

func (s *stub) Address() string { return s.name }
func (s *stub) Close() error    { return nil }
func (s *stub) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	s.n.Add(1)
	select {
	case <-time.After(s.wait):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if s.err != nil {
		return nil, s.err
	}
	m := new(dns.Msg)
	m.SetReply(q)
	normalAnswers(q, m)
	return m, nil
}

// Ein DNS-Server des Netzes, der nicht mehr da ist, darf die anderen nicht aufhalten.
func TestDeadRouterServer(t *testing.T) {
	t.Parallel()
	dead, good := &stub{name: "dead", wait: time.Minute}, &stub{name: "good"}
	r := &routerUp{local: func() []string { return []string{"192.0.2.1", "192.0.2.2"} }, up: map[string]upstream.Upstream{"192.0.2.1": dead, "192.0.2.2": good}}
	b := &bootNames{r: r, m: map[string]bootEntry{}}
	at := time.Now()
	a, err := b.LookupNetIP(context.Background(), "ip", "a.example")
	if err != nil || len(a) == 0 || time.Since(at) > time.Second {
		t.Fatal(a, err, time.Since(at))
	}
	// der einzige eingetragene Server ist weg: der Router hilft beim Nachschlagen
	r.local, r.gates = func() []string { return []string{"192.0.2.1"} }, func() []string { return []string{"192.0.2.2"} }
	a, err = (&bootNames{r: r, m: map[string]bootEntry{}}).LookupNetIP(context.Background(), "ip", "a.example")
	eq(t, len(a) > 0, true, err)
	// festgelegte Bootstrap-Server kommen zuerst dran; antworten sie nicht, hilft das Netz
	own := &stub{name: "own"}
	r.up["192.0.2.3"], r.up["192.0.2.4"] = own, dead
	n := good.n.Load()
	a, _ = (&bootNames{r: r, first: []string{"192.0.2.3"}, m: map[string]bootEntry{}}).LookupNetIP(context.Background(), "ip", "a.example")
	eq(t, len(a) > 0 && own.n.Load() > 0 && good.n.Load() == n, true, "nur der festgelegte")
	a, err = (&bootNames{r: r, first: []string{"192.0.2.4"}, m: map[string]bootEntry{}}).LookupNetIP(context.Background(), "ip", "a.example")
	eq(t, len(a) > 0, true, err)
	_, err = r.ask(context.Background(), question("a.example.", dns.TypeA), nil)
	eq(t, err != nil, true)
}

// Feste IP, kein brauchbarer DNS-Eintrag: NetMonitor nimmt von selbst den Router dieses Netzes.
func TestGatewayWithoutDNS(t *testing.T) {
	s := &Switcher{own: []owned{{GUID: "A", Old4: "127.0.0.1"}}}
	l := []Adapter{{GUID: "V", Up: true, Virtual: true, gate: []string{"10.8.0.1"}}, {GUID: "A", Up: true, gate: []string{"172.20.7.1"}}, {GUID: "D", gate: []string{"10.1.1.1"}}}
	srv, _ := s.local(l)
	eq(t, strings.Join(srv, " "), "172.20.7.1")
	s.own[0].Old4 = "172.20.7.53"
	srv, _ = s.local(l)
	eq(t, strings.Join(srv, " "), "172.20.7.53")
	if real, err := adapters(); err != nil || len(real) == 0 {
		t.Fatal(err)
	} else {
		for _, a := range real {
			eq(t, a.Gateway || len(a.gate) == 0, true)
		}
		t.Log("Router dieses PCs gefunden:", len(gateways(real)))
	}
}

// Falsche Server-IP eingetragen: der Name wird nachgeschlagen, danach geht es gleich den richtigen Weg.
func TestPinnedFallsBackToName(t *testing.T) {
	t.Parallel()
	for _, bad := range []*stub{{name: "x", err: errors.New("certificate")}, {name: "x", wait: time.Minute}} {
		good := &stub{name: "x"}
		p := &pinned{wait: askTimeout, fixed: bad, named: good}
		for range 3 {
			ctx, stop := context.WithTimeout(context.Background(), askTimeout)
			_, err := p.Exchange(ctx, question("a.example.", dns.TypeA))
			stop()
			eq(t, err, nil)
		}
		eq(t, bad.n.Load(), int64(1))
		eq(t, good.n.Load(), int64(3))
	}
	r := newResolvers(func() []string { return nil })
	for a, want := range map[string]bool{"https://cloudflare-dns.com/dns-query": true, "https://1.1.1.1/dns-query": false, "1.1.1.1": false} {
		p, err := r.make(Upstream{ID: "x", Name: "x", Addr: a, Bootstrap: []string{"9.9.9.9"}})
		eq(t, err, nil)
		_, is := p.x.(*pinned)
		eq(t, is, want, a)
	}
}
