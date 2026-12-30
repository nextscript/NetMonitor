package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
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
		if row.ObservationSequence != uint64(i) {
			t.Fatalf("round %d has wrong observation sequence: %+v", i, row)
		}
		if row.NextCheckAt <= time.Now().UnixMilli() {
			t.Fatalf("round %d has no scheduled retry: %+v", i, row)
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

func TestHealthMaintenanceUsesFreshResults(t *testing.T) {
	f := newFake(t, normalAnswers)
	r := newResolvers(func() []string { return nil })
	c := defaults()
	c.On = true
	c.Upstreams = []Upstream{{ID: "test", Name: "Test", Addr: "udp://" + f.addr, Policy: "none", On: true}}
	r.apply(c, true)
	r.maintain(context.Background(), time.Now())
	deadline := time.After(3 * time.Second)
	for f.n.Load() == 0 || r.maintaining.Load() {
		select {
		case <-deadline:
			t.Fatal("first status check did not finish")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if row := r.peers[0].row(time.Now()); row.Health != "ok" || row.NextCheckAt <= time.Now().UnixMilli() {
		t.Fatalf("scheduled check: %+v", row)
	}
	r.maintain(context.Background(), time.Now())
	if r.maintaining.Load() || f.n.Load() != 1 {
		t.Fatal("fresh successful result triggered an unnecessary check")
	}
}

func TestResolverStatusWaitsForNetwork(t *testing.T) {
	a := newApp(t.TempDir(), "5399")
	t.Cleanup(a.stop)
	c := *a.cfg()
	c.On = true
	c.Upstreams = []Upstream{{ID: "test", Name: "Test", Addr: "udp://127.0.0.1:53", Policy: "none", On: true}}
	a.srv.cfg.Store(&c)
	a.res.apply(&c, true)
	a.net.Store(&netState{})
	rows := a.status().Resolvers
	for _, r := range rows {
		if r.ID == "test" {
			if r.State != "waiting" || r.SelectionReason != "network" {
				t.Fatalf("offline status: %+v", r)
			}
			c.On = false
			a.srv.cfg.Store(&c)
			for _, off := range a.status().Resolvers {
				if off.ID == "test" && (off.State != "disabled" || off.SelectionReason != "service-off") {
					t.Fatalf("disabled service status: %+v", off)
				}
			}
			return
		}
	}
	t.Fatalf("configured resolver absent: %+v", rows)
}

func TestHealthCheckNeedsPositiveAnswer(t *testing.T) {
	q := question("example.com.", dns.TypeA)
	m := new(dns.Msg)
	m.SetReply(q)
	if checkAnswer(q, m) {
		t.Fatal("empty NOERROR accepted as positive test")
	}
	m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "wrong.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: []byte{192, 0, 2, 1}}}
	if checkAnswer(q, m) {
		t.Fatal("unrelated A answer accepted")
	}
	m.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "alias.example."}, &dns.A{Hdr: dns.RR_Header{Name: "alias.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: []byte{192, 0, 2, 1}}}
	if !checkAnswer(q, m) {
		t.Fatal("valid CNAME and A answer rejected")
	}
}

func TestHealthCheckUsesSecondNameOnlyWhenNeeded(t *testing.T) {
	f := newFake(t, func(q, m *dns.Msg) {
		if q.Question[0].Name == "example.com." {
			m.Rcode = dns.RcodeNameError
			return
		}
		normalAnswers(q, m)
	})
	r := newResolvers(func() []string { return nil })
	c := defaults()
	c.Upstreams = []Upstream{{ID: "test", Name: "Test", Addr: "udp://" + f.addr, Policy: "none", On: true}}
	r.apply(c, true)
	if r.check(context.Background(), "test") != 1 || f.n.Load() != 2 {
		t.Fatalf("expected recovery with one second test name; requests=%d", f.n.Load())
	}
}

func TestGenerationDropsLateResolverAnswer(t *testing.T) {
	r := newResolvers(func() []string { return nil })
	c := defaults()
	c.Upstreams = []Upstream{{ID: "test", Name: "Test", Addr: "udp://127.0.0.1:53", Policy: "none", On: true}}
	r.apply(c, true)
	entered := make(chan struct{}, 1)
	r.peers[0].x = &sim{deaf: true, plan: func(*dns.Msg) (time.Duration, func(*dns.Msg), error) {
		entered <- struct{}{}
		return 100 * time.Millisecond, nil, nil
	}}
	done := make(chan error, 1)
	go func() { _, err := r.ask(context.Background(), question("example.com.", dns.TypeA)); done <- err }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("old resolver was not queried")
	}
	r.apply(c, true)
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("old answer survived network generation: %v", err)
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

func TestHealthRejectsLateOlderSuccess(t *testing.T) {
	p := &peer{u: Upstream{ID: "test", Name: "Test"}}
	now := time.Now()
	m := new(dns.Msg)
	m.Rcode = dns.RcodeSuccess
	p.observe(now.Add(time.Second), 12, m, nil, "request")
	p.observe(now, 60, m, nil, "check")
	if row := p.row(time.Now()); row.LastRttMs != 12 || row.Source != "request" {
		t.Fatalf("older result overwrote current health: %+v", row)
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

func TestInvalidStampHasSpecificStatus(t *testing.T) {
	r := newResolvers(func() []string { return nil })
	c := defaults()
	c.Upstreams = []Upstream{{ID: "bad", Name: "Bad stamp", Addr: "sdns://bad", Policy: "none", On: true}}
	if err := c.check(); err == nil || safeReason(err) != "stamp" {
		t.Fatalf("configuration did not identify invalid stamp: %v", err)
	}
	r.apply(c, true)
	rows, _ := r.rows()
	var bad *peerRow
	for i := range rows {
		if rows[i].ID == "bad" {
			bad = &rows[i]
		}
	}
	if bad == nil || bad.State != "invalid" || bad.ReasonCode != "stamp" {
		t.Fatalf("resolver status: %+v", rows)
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

func TestFilterRebuildRejectsCorruptList(t *testing.T) {
	c := defaults()
	c.Lists = []List{{ID: "test", Name: "Test", Category: "ads", On: true}}
	dir := t.TempDir()
	l := newLists(dir, nil, func() *Config { return c }, &Hits{}, func() {})
	if _, err := l.importText("test", "||blocked.example^\n", false); err != nil {
		t.Fatal(err)
	}
	l.rebuild()
	if !l.ready.Load() || !l.cur.Load().Check("blocked.example", time.Now()).Blocked {
		t.Fatal("valid list was not installed")
	}
	old := l.cur.Load()
	if err := os.WriteFile(l.file("test"), []byte("||allowed.example^\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l.rebuild()
	if !l.ready.Load() || l.cur.Load() != old {
		t.Fatal("altered list replaced the last good filter")
	}
	restarted := newLists(dir, nil, func() *Config { return c }, &Hits{}, func() {})
	restarted.rebuild()
	if !restarted.ready.Load() || !restarted.cur.Load().Check("blocked.example", time.Now()).Blocked || restarted.cur.Load().Check("allowed.example", time.Now()).Blocked {
		t.Fatal("last authenticated index was not restored after list tampering")
	}
}

func TestListUpdateRejectsUnexpectedRuleLoss(t *testing.T) {
	large := ""
	for i := 0; i < 120; i++ {
		large += fmt.Sprintf("||name%d.example^\n", i)
	}
	body := large
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
	defer web.Close()
	c := defaults()
	c.Lists = []List{{ID: "test", Name: "Test", URL: web.URL, Category: "ads", On: true}}
	l := newLists(t.TempDir(), (&net.Dialer{}).DialContext, func() *Config { return c }, &Hits{}, func() {})
	l.open = true
	l.update(context.Background(), nil, true)
	if l.meta["test"].Rules != 120 {
		t.Fatalf("initial rules: %+v", l.meta["test"])
	}
	body = "||replacement.example^\n"
	l.update(context.Background(), nil, true)
	if l.meta["test"].Error == "" || !l.cur.Load().Check("name0.example", time.Now()).Blocked {
		t.Fatal("unexpected rule loss replaced the valid filter")
	}
}

func TestFilterRejectsForgedManifest(t *testing.T) {
	c := defaults()
	c.Lists = []List{{ID: "test", Name: "Test", Category: "ads", On: true}}
	dir := t.TempDir()
	l := newLists(dir, nil, func() *Config { return c }, &Hits{}, func() {})
	if _, err := l.importText("test", "||blocked.example^\n", false); err != nil {
		t.Fatal(err)
	}
	if err := put(filepath.Join(l.dir, "meta"+ext), kindMeta, map[string]*listMeta{
		"test": {Hash: strings.Repeat("0", 64), Size: 19},
	}); err != nil {
		t.Fatal(err)
	}
	restarted := newLists(dir, nil, func() *Config { return c }, &Hits{}, func() {})
	restarted.rebuild()
	if restarted.trusted.Load() || restarted.ready.Load() {
		t.Fatal("forged list manifest was accepted")
	}
}

func TestFilterRejectsMissingManifestSeal(t *testing.T) {
	c := defaults()
	c.Lists = []List{{ID: "test", Name: "Test", Category: "ads", On: true}}
	dir := t.TempDir()
	l := newLists(dir, nil, func() *Config { return c }, &Hits{}, func() {})
	if _, err := l.importText("test", "||blocked.example^\n", false); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(l.integrityFile()); err != nil {
		t.Fatal(err)
	}
	restarted := newLists(dir, nil, func() *Config { return c }, &Hits{}, func() {})
	restarted.rebuild()
	if restarted.trusted.Load() || restarted.ready.Load() || restarted.failure.Load().(string) != "integrity" {
		t.Fatal("missing integrity record was silently accepted")
	}
	if err := restarted.recover(context.Background()); err != nil {
		t.Fatalf("explicit local recovery failed: %v", err)
	}
	if !restarted.trusted.Load() || !restarted.ready.Load() || !restarted.cur.Load().Check("blocked.example", time.Now()).Blocked {
		t.Fatal("explicit recovery did not restore the validated local list")
	}
}

func TestFilterRejectsDeletedManifestFiles(t *testing.T) {
	c := defaults()
	c.Lists = []List{{ID: "test", Name: "Test", Category: "ads", On: true}}
	dir := t.TempDir()
	l := newLists(dir, nil, func() *Config { return c }, &Hits{}, func() {})
	if _, err := l.importText("test", "||blocked.example^\n", false); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(l.integrityFile()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(l.dir, "meta"+ext)); err != nil {
		t.Fatal(err)
	}
	restarted := newLists(dir, nil, func() *Config { return c }, &Hits{}, func() {})
	restarted.rebuild()
	if restarted.trusted.Load() || restarted.ready.Load() {
		t.Fatal("an existing list was adopted as a fresh installation")
	}
}

func TestFilterIndexCorruptionFallsBackToValidatedList(t *testing.T) {
	c := defaults()
	c.Lists = []List{{ID: "test", Name: "Test", Category: "ads", On: true}}
	dir := t.TempDir()
	l := newLists(dir, nil, func() *Config { return c }, &Hits{}, func() {})
	if _, err := l.importText("test", "||blocked.example^\n", false); err != nil {
		t.Fatal(err)
	}
	l.rebuild()
	if _, err := os.Stat(l.indexFile()); err != nil {
		t.Fatalf("filter index not persisted: %v", err)
	}
	if err := os.WriteFile(l.indexFile(), []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	restarted := newLists(dir, nil, func() *Config { return c }, &Hits{}, func() {})
	restarted.rebuild()
	if !restarted.ready.Load() || !restarted.cur.Load().Check("blocked.example", time.Now()).Blocked {
		t.Fatal("valid source list was not rebuilt after index corruption")
	}
	c.Lists = append(c.Lists, List{ID: "missing", On: true})
	changed := newLists(dir, nil, func() *Config { return c }, &Hits{}, func() {})
	changed.rebuild()
	if changed.ready.Load() || changed.failure.Load().(string) != "list" {
		t.Fatal("old index was reused after the active list configuration changed")
	}
}

func TestLargeListRestoresAuthenticatedIndex(t *testing.T) {
	c := defaults()
	c.Lists = []List{{ID: "large", Name: "Large", Category: "ads", On: true}}
	dir := t.TempDir()
	l := newLists(dir, nil, func() *Config { return c }, &Hits{}, func() {})
	line := "#" + strings.Repeat("x", 1000) + "\n"
	large := "||blocked.example^\n" + strings.Repeat(line, 32_000)
	if len(large) <= 30<<20 {
		t.Fatal("test list is not larger than 30 MiB")
	}
	if _, err := l.importText("large", large, false); err != nil {
		t.Fatal(err)
	}
	l.rebuild()
	if !l.ready.Load() {
		t.Fatal("large list was not installed")
	}
	if err := os.Remove(l.file("large")); err != nil {
		t.Fatal(err)
	}
	restarted := newLists(dir, nil, func() *Config { return c }, &Hits{}, func() {})
	restarted.rebuild()
	if !restarted.ready.Load() || !restarted.cur.Load().Check("blocked.example", time.Now()).Blocked {
		t.Fatal("large authenticated index was not restored without its source file")
	}
}

func TestManifestRemainsTrustedAfterFailedUpdate(t *testing.T) {
	c := defaults()
	dir := t.TempDir()
	l := newLists(dir, nil, func() *Config { return c }, &Hits{}, func() {})
	l.meta["test"] = &listMeta{Error: "temporary", Next: 99, Fails: 2}
	l.save()
	restarted := newLists(dir, nil, func() *Config { return c }, &Hits{}, func() {})
	if !restarted.trusted.Load() || restarted.meta["test"].Next != 0 {
		t.Fatal("an update error incorrectly invalidated the authenticated manifest")
	}
}

func TestLocalResponseTimeIsStoredSeparately(t *testing.T) {
	f := newFake(t, func(q, m *dns.Msg) {
		time.Sleep(time.Millisecond)
		normalAnswers(q, m)
	})
	s, addr := server(t, nil, "", f)
	if got := ask(t, addr, "example.com", dns.TypeA).Rcode; got != dns.RcodeSuccess {
		t.Fatalf("DNS answer: %d", got)
	}
	rows, total := s.store.find(Query{Limit: 10})
	if total == 0 || rows[0].LocalMs <= 0 {
		t.Fatalf("local response duration missing: %+v", rows)
	}
}

func TestPortOwnerForOpenSocket(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	addr, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	if pid := portOwner(addr, true); pid != uint32(os.Getpid()) {
		t.Fatalf("open UDP socket belongs to PID %d, got %d", os.Getpid(), pid)
	}
}

func TestAsyncAppAttribution(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	addr, _ := netip.ParseAddrPort(conn.LocalAddr().String())
	hits := &Hits{}
	store := newStore(t.TempDir(), hits, true, 1)
	e := &Entry{T: time.Now().UnixMilli(), Name: "example.com", Type: "A", Result: "allowed", Ms: 1}
	finish := newApps().capture(store, e, addr, true)
	if finish == nil {
		t.Fatal("attribution worker was unavailable")
	}
	store.add(e, time.Now(), false, false)
	finish(true)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rows, _ := store.find(Query{Limit: 1})
		if len(rows) == 1 && rows[0].Pid == uint32(os.Getpid()) && rows[0].Path != "" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	rows, _ := store.find(Query{Limit: 1})
	t.Fatalf("open socket was not attributed: %+v", rows)
}

func TestRebindingChecksPrivateTargetsAndAliases(t *testing.T) {
	for _, line := range []string{
		"example.com. 60 IN A 192.168.1.1",
		"example.com. 60 IN AAAA fd00::1",
		"example.com. 60 IN CNAME router.local.",
		"example.com. 60 IN HTTPS 1 . ipv4hint=10.0.0.1",
		"example.com. 60 IN SVCB 1 . ipv6hint=fe80::1",
	} {
		rr, err := dns.NewRR(line)
		if err != nil {
			t.Fatal(err)
		}
		m := new(dns.Msg)
		m.Answer = []dns.RR{rr}
		if !rebindingAnswer(m) {
			t.Fatalf("private target escaped: %s", line)
		}
	}
	rr, _ := dns.NewRR("example.com. 60 IN A 93.184.215.14")
	if rebindingAnswer(&dns.Msg{Answer: []dns.RR{rr}}) {
		t.Fatal("public address treated as rebinding")
	}
}

func TestLANRebindingChecksCachedAnswers(t *testing.T) {
	f := newFake(t, func(q, m *dns.Msg) {
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.168.1.4").To4()}}
	})
	s, _ := server(t, nil, "", f)
	q := question("example.com.", dns.TypeA)
	loopback, _ := s.reply(context.Background(), q, &Entry{}, time.Now())
	if loopback.Rcode != dns.RcodeSuccess {
		t.Fatal("loopback query unexpectedly blocked")
	}
	lanEntry := &Entry{Client: "192.168.1.10"}
	lan, _ := s.reply(context.Background(), q, lanEntry, time.Now())
	if lan.Rcode != dns.RcodeServerFailure || lanEntry.Reason != "rebinding" {
		t.Fatalf("LAN received cached private address: %s / %+v", dns.RcodeToString[lan.Rcode], lanEntry)
	}
}

func TestFilterChangeRejectsInflightAnswer(t *testing.T) {
	entered, release := make(chan struct{}, 1), make(chan struct{})
	f := newFake(t, func(q, m *dns.Msg) {
		entered <- struct{}{}
		<-release
		normalAnswers(q, m)
	})
	s, _ := server(t, nil, "", f)
	q := question("example.com.", dns.TypeA)
	done := make(chan *dns.Msg, 1)
	go func() {
		m, _ := s.reply(context.Background(), q, &Entry{}, time.Now())
		done <- m
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("upstream request did not start")
	}
	block := newFilter()
	if err := block.load(List{ID: "test", Name: "Test", Category: "ads"}, strings.NewReader("||example.com^\n")); err != nil {
		t.Fatal(err)
	}
	block.finish()
	s.lists.cur.Store(block)
	close(release)
	if m := <-done; m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("old filter decision survived: %s", dns.RcodeToString[m.Rcode])
	}
	e := &Entry{}
	_, _ = s.reply(context.Background(), q, e, time.Now())
	if e.Result != "blocked" {
		t.Fatalf("changed filter did not block the next query: %+v", e)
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
