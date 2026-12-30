package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func ownFilter(t *testing.T, own string) *Filter {
	t.Helper()
	f := newFilter()
	_ = f.load(List{ID: "b", Category: "ads"}, strings.NewReader("||ads.example^\nexact.example\n@@||gut.ads.example^\n/^re[0-9]/\n"))
	_ = f.load(List{ID: "w", Category: "other", Allow: true}, strings.NewReader("||weiss.example^\n"))
	f.finish()
	return f.withRules(nil, (&Hits{}).of).withOwn(own, true)
}
func TestOwnMatch(t *testing.T) { // Beispiele aus der Beschreibung von AdGuard
	t.Parallel()
	for _, x := range []struct{ rule, block, pass string }{
		{"||example.org^", "example.org a.example.org a.b.example.org", "testexample.org example.org.com"},
		{"||example.org", "example.org a.example.org", "testexample.org"},
		{"example.org", "example.org", "www.example.org"},
		{"EXAMPLE.org # Notiz", "example.org", "www.example.org"},
		{"*.example.org", "www.example.org", "example.org"},
		{"|example", "example.org", "test.example"},
		{"ample.org|", "example.org", "example.org.com"},
		{"|example.org|", "example.org", "a.example.org example.org.com"},
		{"||ads*.example^", "ads1.example x.ads22.example", "bads.example ads.beispiel"},
		{"||Bücher.example^", "xn--bcher-kva.example", "example"},
		{"/example.*/", "example.org my-example.net", "beispiel.org"},
		{"/^AD[0-9]+\\./", "ad12.x", "ad.x"},
		{"0.0.0.0 example.org a.example # Notiz", "example.org a.example www.example.org", "unrelated.example"},
		{":: example.org", "example.org", "www.example.org"},
		{"*$denyallow=com|net", "a.org b.example", "a.com b.net"},
		{"||example.org^$denyallow=sub.example.org", "example.org a.example.org", "sub.example.org a.sub.example.org"},
		{"||example.org^\n@@||example.org^", "", "example.org a.example.org"},
		{"||example.org^\n@@example.org", "a.example.org", "example.org"},
		{"||example.org^$important\n@@||example.org^", "example.org", ""},
		{"||example.org^$important\n@@||example.org^$important", "", "example.org"},
		{"||example.org^$important\n@@/example.*/", "", "example.org"},
		{"||example.org^\n||example.org^$badfilter", "", "example.org"},
		{"||example.org^\n@@||example.org^\n@@||example.org^$badfilter", "example.org", ""},
		{"127.0.0.1 x.example\n! ||example.org^\n# ||example.org^", "", "example.org"},
		{"||weiss.example^", "", "weiss.example"},             // Whitelist-Liste schlägt eigene Sperre
		{"||weiss.example^$important", "weiss.example", ""},   // außer sie ist ausdrücklich wichtig
		{"@@||ads.example^", "", "ads.example x.ads.example"}, // eigene Freigabe schlägt Sperrliste
		{"||ads.example^$badfilter", "exact.example", "ads.example x.ads.example"},
		{"exact.example$badfilter", "ads.example", "exact.example"},
		{"/^re[0-9]/$badfilter", "ads.example", "re1.example"},
		{"@@||gut.ads.example^$badfilter", "gut.ads.example", ""},
	} {
		f := ownFilter(t, x.rule)
		if f.text != nil {
			eq(t, len(f.text.Bad), 0, x.rule, f.text.Bad)
		}
		for i, l := range []string{x.block, x.pass} {
			for _, n := range strings.Fields(l) {
				eq(t, f.Decide(askOf(n, dns.TypeA, ""), time.Now()).Blocked, i == 0, x.rule, n)
			}
		}
	}
	f := ownFilter(t, "||t.example^$dnstype=AAAA|https\n||n.example^$dnstype=~A|~CNAME\n||c.example^$client=192.168.0.0/24|~192.168.0.7")
	for _, x := range []struct {
		n, from string
		t       uint16
		no      bool
	}{{"t.example", "", dns.TypeA, false}, {"t.example", "", dns.TypeAAAA, true}, {"t.example", "", dns.TypeHTTPS, true}, {"n.example", "", dns.TypeA, false}, {"n.example", "", dns.TypeAAAA, true}, {"c.example", "", 1, false}, {"c.example", "192.168.0.9", 1, true}, {"c.example", "192.168.0.7", 1, false}, {"c.example", "192.168.1.9", 1, false}} {
		eq(t, f.Decide(askOf(x.n, x.t, x.from), time.Now()).Blocked, x.no, x)
	}
}
func TestOwnBad(t *testing.T) { // eine falsche Zeile stört die anderen nicht und wird genannt
	t.Parallel()
	o := parseOwn("||gut.example^\r\n\r\nnicht gut\n||x.example^$third-party\n/(/\n||y.example^$\n1.2.3.4\n1.2.3.4 bad_/x\n/(?=a)/\n||z.example^$dnsrewrite=1.2.3\n||z.example^$dnstype=QUATSCH\nexample.com##.ad\n1.2.3.4 a.example$badfilter\n||https://x.example/\n@@||auch-gut.example^\n||q.example^$dnsrewrite=NOERROR;A;::1\n||r.example^$ctag=device_pc\n||")
	s := ""
	for _, b := range o.Bad {
		s += fmt.Sprint(b.Line, b.Why[:1], " ")
	}
	eq(t, s, "3d 4m 5r 6r 7d 8d 9r 10m 11m 12d 13d 14d 16m 17m 18d ")
	eq(t, o.Rules, 2)
}
func TestOwnAnswer(t *testing.T) {
	t.Parallel()
	up := newFake(t, normalAnswers)
	s, a := server(t, func(c *Config) {
		c.Own = "127.0.0.1 example.org\n10.0.0.1 zwei.example\n10.0.0.2 zwei.example\nabcd::1 zwei.example\n1.1.1.9 frei.example\n@@||frei.example^\n||kurz.example^$dnsrewrite=1.2.3.4\n||alias.example^$dnsrewrite=ziel.example\n||werb.example^$dnsrewrite=ads.example\n||nein.example^$dnsrewrite=REFUSED\n||leer.example^$dnstype=AAAA,dnsrewrite=NOERROR;;\n||text.example^$dnsrewrite=NOERROR;TXT;hallo \\\"du\n||post.example^$dnsrewrite=NOERROR;MX;32 mail.example\n||web.example^$dnsrewrite=NOERROR;HTTPS;32 web2.example alpn=h3\n||auf.example^$dnsrewrite=9.9.9.1\n||auf.example^$dnsrewrite=9.9.9.2\n@@||auf.example^$dnsrewrite=9.9.9.1\n||ganz.example^$dnsrewrite=9.9.9.1\n@@||ganz.example^$dnsrewrite\n||selbst.example^$dnsrewrite=www.selbst.example"
	}, "||ads.example^\n||kurz.example^", up)
	eq(t, len(s.lists.cur.Load().text.Bad), 0, s.lists.cur.Load().text.Bad)
	eq(t, ip(ask(t, a, "example.org", dns.TypeA)), "127.0.0.1")
	eq(t, ip(ask(t, a, "www.example.org", dns.TypeA)), "127.0.0.1", "Hosts-Sperre gilt auch für Subdomains")
	m := ask(t, a, "example.org", dns.TypeAAAA)
	eq(t, len(m.Answer), 0)
	eq(t, m.Rcode, 0)
	eq(t, len(ask(t, a, "zwei.example", dns.TypeA).Answer), 2)
	eq(t, len(ask(t, a, "zwei.example", dns.TypeAAAA).Answer), 1)
	eq(t, ip(ask(t, a, "frei.example", dns.TypeA)), "192.0.2.1", "Freigabe hebt die Hosts-Zeile auf")
	eq(t, ip(ask(t, a, "x.kurz.example", dns.TypeA)), "1.2.3.4", "vor den Listen")
	m = ask(t, a, "alias.example", dns.TypeA)
	eq(t, len(m.Answer), 2)
	eq(t, m.Answer[0].(*dns.CNAME).Target, "ziel.example.")
	eq(t, ip(ask(t, a, "werb.example", dns.TypeA)), "0.0.0.0", "Ziel wird geprüft")
	eq(t, ask(t, a, "nein.example", dns.TypeA).Rcode, dns.RcodeRefused)
	eq(t, ip(ask(t, a, "leer.example", dns.TypeA)), "192.0.2.1")
	m = ask(t, a, "leer.example", dns.TypeAAAA)
	eq(t, m.Rcode+len(m.Answer), 0)
	eq(t, len(ask(t, a, "text.example", dns.TypeTXT).Answer), 1)
	eq(t, ask(t, a, "post.example", dns.TypeMX).Answer[0].(*dns.MX).Mx, "mail.example.")
	eq(t, ask(t, a, "web.example", dns.TypeHTTPS).Answer[0].(*dns.HTTPS).Target, "web2.example.")
	eq(t, ip(ask(t, a, "auf.example", dns.TypeA)), "9.9.9.2")
	eq(t, ip(ask(t, a, "ganz.example", dns.TypeA)), "192.0.2.1")
	eq(t, ip(ask(t, a, "www.selbst.example", dns.TypeA)), "192.0.2.1", "keine Schleife")
}
func TestOwnMoves(t *testing.T) { // die früheren einzelnen Regeln werden zu Zeilen
	t.Parallel()
	dir := t.TempDir()
	c := defaults()
	c.Own = "schon.example"
	c.Rules = []Rule{{ID: "1", Domain: "a.example", Kind: "sub", On: true}, {ID: "2", Domain: "b.example", Kind: "exact", Allow: true, On: true}, {ID: "3", Domain: "c.example", Kind: "wild"}, {ID: "4", Domain: "^x$", Kind: "regex", On: true}, {ID: "5", Domain: "zeit.example", Kind: "sub", Allow: true, On: true, Until: time.Now().Add(time.Hour).UnixMilli()}, {ID: "6", Domain: "schon.example", Kind: "exact", On: true}}
	b, _ := json.Marshal(c)
	_ = os.WriteFile(filepath.Join(dir, "config.json"), b, 0o600)
	n, err := loadConfig(dir)
	eq(t, err, nil)
	eq(t, n.Own, "schon.example\n||a.example^\n@@b.example\n! *.c.example\n/^x$/\n")
	eq(t, len(n.Rules), 1)
	eq(t, n.Rules[0].Domain, "zeit.example")
	eq(t, parseOwn(n.Own).Rules, 4)
	f := newFilter()
	f.finish()
	g := f.withRules(n.Rules, (&Hits{}).of).withOwn("||zeit.example^$important", true)
	eq(t, g.Decide(askOf("zeit.example", 1, ""), time.Now()).Reason, "user-allow", "befristet geht vor")
}
func FuzzOwn(f *testing.F) {
	for _, s := range []string{"||a.b^$dnsrewrite=NOERROR;MX;3 x", "/a/$important", "@@", "|", "||*^", "1.1.1.1 a", "$", "@@/$", "/$/", "a$badfilter", "||a^$client='x\\,y'"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		o := parseOwn(s)
		for _, ty := range []uint16{1, 5, 15, 16, 28, 65} {
			q := Ask{"a.b.example", ty, netip.MustParseAddr("127.0.0.1")}
			o.pick(q)
			o.answer(q, true)
		}
	})
}

func TestBlockSettings(t *testing.T) { // Sperrmodus, eigene Adresse und TTL
	t.Parallel()
	up := newFake(t, normalAnswers)
	for _, x := range []struct{ mode, a, aaaa, host string }{{"default", "0.0.0.0", "::", "127.0.0.1"}, {"zero", "0.0.0.0", "::", "0.0.0.0"}, {"custom", "192.0.2.50", "", "192.0.2.50"}} {
		_, a := server(t, func(c *Config) {
			c.BlockMode, c.BlockV4, c.BlockTTL, c.Own = x.mode, "192.0.2.50", 77, "127.0.0.1 lokal.example\n192.0.2.9 fest.example"
		}, "||ads.example^", up)
		m := ask(t, a, "ads.example", dns.TypeA)
		eq(t, ip(m), x.a, x.mode)
		eq(t, m.Answer[0].Header().Ttl, 77)
		m = ask(t, a, "ads.example", dns.TypeAAAA)
		eq(t, ip(m), x.aaaa, x.mode)
		eq(t, m.Rcode, 0)
		eq(t, ip(ask(t, a, "lokal.example", dns.TypeA)), x.host, x.mode)
		eq(t, ip(ask(t, a, "fest.example", dns.TypeA)), "192.0.2.9", x.mode)
	}
	_, a := server(t, func(c *Config) { c.BlockMode, c.BlockTTL = "nxdomain", 55 }, "||ads.example^", up)
	eq(t, ask(t, a, "ads.example", dns.TypeA).Ns[0].Header().Ttl, 55)
}
func TestTTLLimits(t *testing.T) {
	t.Parallel()
	mk := func(ttl uint32) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("a.example.", 1)
		r, _ := dns.NewRR(fmt.Sprintf("a.example. %d IN A 192.0.2.1", ttl))
		m.Answer = []dns.RR{r}
		return m
	}
	for _, x := range [][4]uint32{{0, 0, 0, 0}, {0, 60, 0, 60}, {30, 60, 0, 60}, {90, 60, 100, 90}, {900, 60, 100, 100}, {900, 0, 0, 900}, {5, 0, 100, 5}} {
		m := mk(x[0])
		limitTTL(m, x[1], x[2])
		eq(t, m.Answer[0].Header().Ttl, x[3], x)
	}
	c := newCache(1 << 20)
	k := cacheKey{name: "a.example", typ: dns.TypeA}
	c.put(k, mk(0), "u", time.Now(), false)
	if c.get(k, time.Now(), 0) != nil {
		t.Fatal("TTL 0 answer was cached")
	}
	m := new(dns.Msg)
	m.SetQuestion("a.example.", 1)
	m.Rcode = dns.RcodeNameError
	r, _ := dns.NewRR("example. 5 IN SOA a. b. 1 1 1 1 5")
	m.Ns = []dns.RR{r}
	limitTTL(m, 60, 0)
	eq(t, ttlOf(m), time.Minute, "auch „gibt es nicht“")
}
func TestSignedTTLNoStale(t *testing.T) {
	t.Parallel()
	now := time.Now()
	m := new(dns.Msg)
	m.SetQuestion("a.example.", dns.TypeA)
	m.Answer = []dns.RR{
		rr("a.example. 600 IN A 192.0.2.1"),
		&dns.RRSIG{Hdr: dns.RR_Header{Name: "a.example.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 600}, TypeCovered: dns.TypeA, Algorithm: 13, Labels: 2, OrigTtl: 600, Expiration: uint32(now.Add(20 * time.Second).Unix()), Inception: uint32(now.Add(-time.Hour).Unix()), KeyTag: 1, SignerName: "example.", Signature: "AA=="},
	}
	limitTTL(m, 300, 0)
	if got := ttlOf(m); got <= 0 || got > 20*time.Second {
		t.Fatalf("signed response TTL %s", got)
	}
	c := newCache(1 << 20)
	k := cacheKey{name: "a.example", typ: dns.TypeA, do: true}
	c.put(k, m, "u", now, false)
	if c.get(k, now, 0) == nil {
		t.Fatal("fresh signed answer missing")
	}
	if c.get(k, now.Add(30*time.Second), time.Hour) != nil {
		t.Fatal("expired signed answer returned stale")
	}
}
func TestOptimistic(t *testing.T) { // abgelaufen: sofort antworten, im Hintergrund erneuern
	t.Parallel()
	up := newFake(t, normalAnswers)
	s, a := server(t, func(c *Config) { c.Optimistic = true }, "", up)
	ask(t, a, "alt.example", dns.TypeA)
	s.cache.mu.Lock()
	for _, it := range s.cache.m {
		it.at = it.at.Add(-it.ttl - time.Minute)
	}
	s.cache.mu.Unlock()
	n := up.n.Load()
	m := ask(t, a, "alt.example", dns.TypeA)
	eq(t, ip(m), "192.0.2.1")
	eq(t, m.Answer[0].Header().Ttl <= 30, true)
	for range 100 {
		if up.n.Load() > n {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	eq(t, up.n.Load() > n, true, "erneuert")
}
func TestNewSettings(t *testing.T) {
	t.Parallel()
	bad := func(set func(c *Config)) string {
		c := defaults()
		set(c)
		if err := c.check(); err != nil {
			return err.(*Fail).Code
		}
		return ""
	}
	eq(t, bad(func(c *Config) { c.TTLMin, c.TTLMax = 100, 50 }), "ttl")
	eq(t, bad(func(c *Config) { c.TTLMin = 100 }), "")
	eq(t, bad(func(c *Config) { c.BlockV4 = "::1" }), "address")
	eq(t, bad(func(c *Config) { c.BlockV6 = "2001:db8::1" }), "")
	eq(t, bad(func(c *Config) { c.Bootstrap = []string{"127.0.0.1"} }), "address")
	eq(t, bad(func(c *Config) { c.Bootstrap = []string{"dns.example"} }), "address")
	c := defaults()
	eq(t, c.TTLMin, uint32(300))
	eq(t, c.TTLMax, uint32(84600))
	eq(t, c.wait(), askTimeout)
	c.Timeout = 7
	eq(t, c.wait(), 7*time.Second)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"schema":1,"version":3,"blockMode":"zero"}`), 0o600)
	o, err := loadConfig(dir)
	eq(t, err, nil)
	eq(t, o.BlockMode, "default", "alter Stand")
	eq(t, o.Rate, 30)
}

// Erkennungsserver bleiben trotz Sperrliste erreichbar, eigene Sperren gehen vor.
func TestWalls(t *testing.T) {
	f := newFilter()
	_ = f.load(List{ID: "l", Category: "ads"}, strings.NewReader("0.0.0.0 html-load.com\n||content-loader.com^\n||doubleclick.net^\n||googlesyndication.com^\n||werbung.example^\n"))
	f.finish()
	why := func(mode, own, name string) string {
		v := f.withRules(nil, (&Hits{}).of).withOwn(own, true).withWalls(mode).Decide(askOf(name, 1, ""), time.Now())
		eq(t, v.Blocked, v.Reason == "list" || v.Reason == "user-block", name)
		return v.Reason
	}
	for _, x := range [][4]string{
		{"normal", "", "html-load.com", "wall"}, {"normal", "", "fb.content-loader.com", "wall"}, {"normal", "", "www3.doubleclick.net", "wall"},
		{"normal", "", "9.stg.content-loader.com", "wall"}, {"normal", "", "ad.doubleclick.net", "list"}, {"normal", "", "x.www3.doubleclick.net", "list"}, {"normal", "", "werbung.example", "list"},
		{"normal", "", "pagead2.googlesyndication.com", "list"}, {"strong", "", "pagead2.googlesyndication.com", "wall"}, {"strong", "", "tpc.googlesyndication.com", "list"},
		{"off", "", "html-load.com", "list"}, {"", "", "html-load.com", "list"}, {"normal", "", "css-load.com", ""}, {"normal", "", "nothtml-load.com", ""},
		{"normal", "||html-load.com^", "html-load.com", "user-block"}, {"normal", "@@||html-load.com^", "html-load.com", "user-allow"},
	} {
		eq(t, why(x[0], x[1], x[2]), x[3], strings.Join(x[:3], " "))
	}
}

// Ältere Einstellungen bekommen die Funktion und die Liste genau einmal.
func TestWallsAdopted(t *testing.T) {
	dir := t.TempDir()
	c := defaults()
	c.Walls, c.Lists = "", []List{{ID: "stevenblack", Name: "S", URL: "https://s.example/", Category: "other", On: true}}
	if err := put(filepath.Join(dir, "adblock"+ext), kindAdblock, c); err != nil {
		t.Fatal(err)
	}
	n, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, n.Walls, wallsNormal)
	eq(t, len(n.Lists), 2)
	eq(t, n.list(wallList) != nil && n.list(wallList).On, true)
	n.Lists, n.Walls = n.Lists[:1], wallsOff // entfernt und abgeschaltet: bleibt so
	_ = put(filepath.Join(dir, "adblock"+ext), kindAdblock, n)
	n, _ = loadConfig(dir)
	eq(t, n.Walls+strconv.Itoa(len(n.Lists)), "off1")
}

// Das Verzeichnis der Oberfläche muss die mitgelieferten Listen genauso nennen, sonst entstünden Doppelte.
func TestCatalogMatchesBuiltins(t *testing.T) {
	b, err := os.ReadFile("../src/listcatalog.h")
	if err != nil {
		t.Skip(err)
	}
	for _, l := range builtinLists {
		eq(t, strings.Contains(string(b), fmt.Sprintf("{%q, %q, %q, %q, ", l.ID, l.Name, l.Category, l.URL)), true, l.ID)
	}
}

func TestListOnce(t *testing.T) {
	for _, x := range [][2]string{
		{hagezi + "multi.txt", "https://cdn.jsdelivr.net/gh/HaGeZi/dns-blocklists@latest/adblock/multi.txt"},
		{hagezi + "multi.txt", "https://github.com/hagezi/dns-blocklists/raw/refs/heads/main/adblock/multi.txt"},
		{"https://small.oisd.nl/", "http://www.small.oisd.nl"},
	} {
		eq(t, listKey(x[0]), listKey(x[1]), x[1])
	}
	eq(t, listKey(hagezi+"multi.txt") == listKey(hagezi+"pro.txt"), false, "verschieden")
	eq(t, listKey("https://a.example/l?x=1") == listKey("https://a.example/l?x=2"), false, "Abfrage")
	for _, u := range []string{hagezi + "multi.txt", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_34.txt"} {
		c := &Config{Lists: []List{{ID: "own", Name: "Meine", URL: u}}}
		c.applyProfile("normal")
		n := 0
		for _, l := range c.Lists {
			if l.ID == "own" || l.ID == "hagezi-normal" {
				n++
			}
		}
		eq(t, n, 1, u)
		eq(t, c.list("own").On, true, u)
		c.applyProfile("light")
		eq(t, c.list("own").On, true, "eigene Listen bleiben an")
	}
}

// Bis 1.1.4 ordneten zwei Listen nur ein. Alte Einstellungen stellen sich von selbst um; ausgeschaltete bleiben aus.
func TestKindListsBlock(t *testing.T) {
	c := defaults()
	c.applyProfile("normal")
	c.list("kind-ads").Classify, c.list("kind-tracking").Classify = true, true
	c.list("kind-tracking").On = false
	eq(t, c.check(), nil)
	eq(t, c.list("kind-ads").On && !c.list("kind-ads").Classify, true, "sperrt")
	eq(t, c.list("kind-tracking").On || c.list("kind-tracking").Classify, false, "bleibt aus")
	for p := range profiles {
		c.applyProfile(p)
		for _, l := range c.Lists {
			eq(t, l.Classify, false, p, l.ID)
		}
	}
	f := newFilter()
	eq(t, f.load(*c.list("kind-ads"), strings.NewReader("0.0.0.0 werbung.example\n")), nil)
	f.finish()
	eq(t, f.Decide(askOf("werbung.example", 1, ""), time.Now()).Reason, "list")
}
