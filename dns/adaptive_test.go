package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime"
	"sort"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

// sim ist ein Resolver mit vorgegebener Laufzeit; in synctest vergeht die Zeit nur scheinbar.
type sim struct {
	plan  func(q *dns.Msg) (time.Duration, func(m *dns.Msg), error)
	deaf  bool // beachtet den Kontext nicht, wie DoT
	n     atomic.Int64
	probe atomic.Int64
	bytes atomic.Int64
}

func (s *sim) Address() string { return "sim" }
func (s *sim) Close() error    { return nil }
func (s *sim) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if q.Question[0].Name == "example.com." {
		s.probe.Add(1)
	} else {
		s.n.Add(1)
	}
	d, set, err := s.plan(q)
	s.bytes.Add(int64(q.Len()))
	if d < time.Hour && err == nil { // auch eine verspätete Antwort kommt noch an
		s.bytes.Add(int64(q.Len() + 16))
	}
	if s.deaf {
		time.Sleep(d)
	} else {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err != nil {
		return nil, err
	}
	m := new(dns.Msg)
	m.SetReply(q)
	m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: []byte{192, 0, 2, 1}}}
	if set != nil {
		set(m)
	}
	return m, nil
}

const ms = time.Millisecond

func after(d time.Duration) *sim {
	return &sim{plan: func(*dns.Msg) (time.Duration, func(*dns.Msg), error) { return d, nil, nil }}
}
func rcode(d time.Duration, rc int, ede ...uint16) *sim {
	return &sim{plan: func(*dns.Msg) (time.Duration, func(*dns.Msg), error) {
		return d, func(m *dns.Msg) {
			m.Rcode, m.Answer = rc, nil
			for _, e := range ede {
				m.SetEdns0(1232, false)
				m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: e}}
			}
		}, nil
	}}
}
func broken(d time.Duration) *sim {
	return &sim{plan: func(*dns.Msg) (time.Duration, func(*dns.Msg), error) { return d, nil, errors.New("reset") }}
}
func pool(set func(c *Config), l ...*sim) *Resolvers {
	r := newResolvers(func() []string { return nil })
	r.c.Strategy = "adaptive"
	if set != nil {
		set(r.c)
	}
	for i, x := range l {
		r.peers = append(r.peers, &peer{u: Upstream{ID: fmt.Sprint(i), Name: fmt.Sprint("U", i), Addr: fmt.Sprint("9.9.9.", i+1), Policy: "none", On: true}, x: x})
	}
	r.router = &peer{u: r.router.u, x: after(5 * ms)}
	return r
}

// wired: apply legt neue Verbindungen an und braucht dafür den echten Router.
func wired(r *Resolvers) *Resolvers {
	r.router = newResolvers(r.local).router
	return r
}
func (p *peer) fill(n int, ms float64, at time.Time) {
	for range n {
		p.note(ms, nil, at)
	}
	p.used = at
}
func timed(r *Resolvers, name string) (*answer, error, time.Duration) {
	ctx, stop := context.WithTimeout(context.Background(), 6*time.Second)
	defer stop()
	t := time.Now()
	a, err := r.ask(ctx, question(name+".", dns.TypeA))
	return a, err, time.Since(t)
}

func TestAdaptiveHedge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // schneller Erster: nie ein Zweiter
		a, b := after(8*ms), after(12*ms)
		r := pool(nil, a, b)
		r.peers[0].fill(20, 25, time.Now())
		x, err, d := timed(r, "a.example")
		eq(t, err, nil)
		eq(t, d, 8*ms)
		time.Sleep(time.Second)
		eq(t, x.up, "U0")
		eq(t, a.n.Load()+b.n.Load(), int64(1))
	})
	synctest.Test(t, func(t *testing.T) { // Beispiel der Vorgabe: 25 + 12 = 37 ms
		a, b := after(200*ms), after(12*ms)
		r := pool(nil, a, b)
		r.peers[0].fill(20, 25, time.Now())
		x, err, d := timed(r, "a.example")
		eq(t, err, nil)
		eq(t, d, 37*ms)
		eq(t, x.up, "U1")
		p := r.peers[0]
		eq(t, p.errs, 0, "Abbruch ist kein Fehler")
		eq(t, p.n, 20)
		eq(t, p.hung, 1)
		eq(t, p.lost, 1)
		// Budget leer: warten auf den Ersten, keine Zweitanfrage
		p.behind = 0 // er hat inzwischen wieder geantwortet
		x, _, d = timed(r, "b.example")
		eq(t, x.up, "U0")
		eq(t, d, 200*ms)
		eq(t, b.n.Load(), int64(1))
	})
	synctest.Test(t, func(t *testing.T) { // kalt: 50 ms; auch bei einem Transport ohne Abbruch
		a, b := after(time.Second), after(12*ms)
		a.deaf = true
		_, err, d := timed(pool(nil, a, b), "a.example")
		eq(t, err, nil)
		eq(t, d, 62*ms)
		time.Sleep(2 * time.Second) // der taube Transport endet
	})
	synctest.Test(t, func(t *testing.T) { // drei Ziele: höchstens zwei zugleich, der Dritte erst nach beiden
		a, b, c := broken(100*ms), broken(100*ms), after(5*ms)
		x, err, d := timed(pool(nil, a, b, c), "a.example")
		eq(t, err, nil)
		eq(t, x.up, "U2")
		eq(t, d, 155*ms)
		eq(t, a.n.Load()+b.n.Load()+c.n.Load(), int64(3))
	})
	synctest.Test(t, func(t *testing.T) { // gleichzeitig: Antwort genau beim Ablauf des Timers
		for i := range 200 {
			a, b := after(50*ms), after(0)
			r := pool(nil, a, b)
			x, err, d := timed(r, "a.example")
			eq(t, err, nil, i)
			eq(t, x != nil && d == 50*ms, true)
			synctest.Wait()
			if s := r.peers[0].n + r.peers[1].n; s < 1 || s > 2 || r.peers[0].n > 1 || r.peers[1].n > 1 {
				t.Fatal("doppelt verbucht", s)
			}
		}
	})
	synctest.Test(t, func(t *testing.T) { // Abbruch von außen, auch genau beim Timer
		for _, end := range []time.Duration{20 * ms, 50 * ms, 70 * ms} {
			r := pool(nil, after(time.Second), after(time.Second))
			ctx, stop := context.WithTimeout(context.Background(), end)
			at := time.Now()
			_, err := r.ask(ctx, question("a.example.", dns.TypeA))
			stop()
			eq(t, errors.Is(err, context.DeadlineExceeded), true, err)
			eq(t, time.Since(at), end)
			synctest.Wait()
			eq(t, r.peers[0].n+r.peers[1].n, 0, "abgelaufener Auftrag ist kein Resolverfehler")
		}
	})
}
func TestAdaptiveSilent(t *testing.T) { // der Favorit verstummt: nach drei verlorenen Rennen gewechselt, ohne Fehler und ohne Fristende
	synctest.Test(t, func(t *testing.T) {
		a, b := after(time.Hour), after(12*ms)
		r := pool(nil, a, b)
		r.peers[0].fill(20, 5, time.Now())
		r.ad.credit = creditMax
		for i := range 10 {
			x, err, d := timed(r, fmt.Sprint("n", i, ".example"))
			eq(t, err, nil)
			eq(t, x.up, "U1")
			want := 12 * ms
			if i < 3 {
				want = 22 * ms
			}
			eq(t, d, want, i)
		}
		eq(t, a.n.Load(), int64(3))
		eq(t, r.peers[0].errs, 0)
		time.Sleep(time.Minute) // ohne gelungene Probe kein Weg zurück
		for i := range 5 {
			timed(r, fmt.Sprint("m", i, ".example"))
			time.Sleep(2 * time.Second)
		}
		eq(t, a.n.Load(), int64(3))
	})
}
func TestAdaptiveStairs(t *testing.T) { // niemand wartet die volle Frist auf einen verstummten Resolver, solange es Ersatz gibt
	synctest.Test(t, func(t *testing.T) { // 100 gleichzeitig beim Start, eine Gutschrift: die erste Rettung weckt alle
		a, b := after(time.Hour), after(12*ms)
		r := pool(nil, a, b)
		r.ad.credit = creditCost - 100 // nach 100 Aufträgen genau eine
		done := make(chan time.Duration)
		for i := range 100 {
			go func() {
				_, err, d := timed(r, fmt.Sprint("n", i, ".example"))
				if err != nil {
					t.Error(err)
				}
				done <- d
			}()
		}
		var top time.Duration
		for range 100 {
			top = max(top, <-done)
		}
		eq(t, top, 74*ms, "50 + 12 + 12")
		eq(t, a.n.Load(), int64(100))
		eq(t, b.n.Load(), int64(100), "jede Frage genau einmal")
	})
	synctest.Test(t, func(t *testing.T) { // kein Budget und kein anderer Auftrag: 300 ms
		r := pool(nil, after(time.Hour), after(12*ms))
		r.ad.credit = 0
		_, err, d := timed(r, "a.example")
		eq(t, err, nil)
		eq(t, d, 312*ms)
	})
	synctest.Test(t, func(t *testing.T) { // der Erste lehnt ab, der Zweite schweigt: der Dritte nach 300 ms
		a, b, c := broken(5*ms), after(time.Hour), after(12*ms)
		_, err, d := timed(pool(nil, a, b, c), "a.example")
		eq(t, err, nil)
		eq(t, d, 317*ms)
		eq(t, a.n.Load()+b.n.Load()+c.n.Load(), int64(3))
	})
	synctest.Test(t, func(t *testing.T) { // der Zweite ist bekannt, schweigt aber seit mehreren Fristen: seine lange Frist hält niemanden auf
		b, c := after(time.Hour), after(12*ms)
		r := pool(nil, broken(5*ms), b, c)
		r.peers[1].fill(20, 20, time.Now())
		r.peers[1].back = 3
		r.ad.fav = r.peers[0]
		_, err, d := timed(r, "a.example")
		eq(t, err, nil)
		eq(t, d <= 317*ms, true, d)
	})
	synctest.Test(t, func(t *testing.T) { // der letzte mögliche darf langsam sein, auch mit guten Messwerten
		r := pool(func(c *Config) { c.Failover = false }, after(900*ms))
		r.peers[0].fill(20, 20, time.Now())
		_, err, d := timed(r, "a.example")
		eq(t, err, nil)
		eq(t, d, 900*ms)
	})
	synctest.Test(t, func(t *testing.T) { // ohne Failover hilft niemand
		b := after(12 * ms)
		_, err, d := timed(pool(func(c *Config) { c.Failover = false }, after(time.Hour), b), "a.example")
		eq(t, err != nil, true)
		eq(t, d, askTimeout)
		eq(t, b.n.Load(), int64(0))
	})
}
func TestAdaptiveAnswers(t *testing.T) {
	for _, x := range []struct {
		name string
		a    *sim
		up   string
		rc   int
		n    int64
	}{
		{"NXDOMAIN", rcode(5*ms, dns.RcodeNameError), "U0", dns.RcodeNameError, 0},
		{"gesperrt", rcode(5*ms, dns.RcodeRefused, 15), "U0", dns.RcodeRefused, 0},
		{"DNSSEC", rcode(5*ms, dns.RcodeServerFailure, 6), "U0", dns.RcodeServerFailure, 0},
		{"SERVFAIL", rcode(5*ms, dns.RcodeServerFailure), "U1", 0, 1},
		{"Fehler", broken(5 * ms), "U1", 0, 1},
	} {
		synctest.Test(t, func(t *testing.T) {
			b := after(7 * ms)
			a, err, d := timed(pool(nil, x.a, b), "a.example")
			eq(t, err, nil, x.name)
			eq(t, a.up, x.up, x.name)
			eq(t, a.m.Rcode, x.rc, x.name)
			eq(t, b.n.Load(), x.n, x.name)
			eq(t, d, 5*ms+time.Duration(x.n)*7*ms, x.name)
		})
	}
	synctest.Test(t, func(t *testing.T) { // der Zweite sperrt ausdrücklich: gilt, obwohl der Erste noch antworten könnte
		a, err, d := timed(pool(nil, after(200*ms), rcode(10*ms, dns.RcodeNameError)), "a.example")
		eq(t, err, nil)
		eq(t, a.m.Rcode, dns.RcodeNameError)
		eq(t, d, 60*ms)
	})
	synctest.Test(t, func(t *testing.T) { // nur schwache Antworten: die erste, ohne Router
		r := pool(func(c *Config) { c.Fallback = true }, rcode(5*ms, dns.RcodeServerFailure), rcode(5*ms, dns.RcodeRefused))
		a, err, _ := timed(r, "a.example")
		eq(t, err, nil)
		eq(t, a.m.Rcode, dns.RcodeServerFailure)
		eq(t, r.router.x.(*sim).n.Load(), int64(0))
		r = pool(func(c *Config) { c.Fallback = true }, broken(5*ms), broken(5*ms))
		a, err, d := timed(r, "a.example")
		eq(t, err, nil)
		eq(t, a.fell, true, "Router erst nach allen")
		eq(t, d, 15*ms)
		_, err, _ = timed(pool(nil, broken(ms), broken(ms)), "a.example")
		eq(t, err != nil, true)
	})
}
func TestAdaptiveLimits(t *testing.T) {
	slow := func() *sim { return after(250 * ms) } // unter 300 ms: danach hilft der Zweite auch ohne Budget
	for name, x := range map[string]struct {
		set func(r *Resolvers)
		up  string
	}{
		"Failover aus":   {func(r *Resolvers) { r.c.Failover = false }, "U0"},
		"Budget leer":    {func(r *Resolvers) { r.ad.credit = 0 }, "U0"},
		"ein Ziel":       {func(r *Resolvers) { r.peers = r.peers[:1] }, "U0"},
		"anderer Filter": {func(r *Resolvers) { r.peers[1].u.Policy = "ads" }, "U0"},
		"Klartext":       {func(r *Resolvers) { r.peers[0].u.Addr = "https://a.example/" }, "U0"},
		"Zweiter ruht":   {func(r *Resolvers) { r.peers[1].cool = time.Now().Add(time.Minute) }, "U0"},
		"Router":         {func(r *Resolvers) { r.c.Custom = false }, "Router"},
	} {
		synctest.Test(t, func(t *testing.T) {
			b := after(ms)
			r := pool(nil, slow(), b)
			x.set(r)
			a, err, _ := timed(r, "a.example")
			eq(t, err, nil, name)
			eq(t, a.up, x.up, name)
			eq(t, b.n.Load(), int64(0), name)
		})
	}
	synctest.Test(t, func(t *testing.T) { // eine Gutschrift je zehn Aufträge, höchstens fünf
		r := pool(nil, slow(), after(ms))
		r.ad.credit = 0
		won := 0
		for i := range 100 {
			r.ad.fav, r.peers[0].behind = r.peers[0], 0
			r.ad.at = time.Now().Add(time.Hour) // Favorit bleibt
			if a, _, _ := timed(r, fmt.Sprint("n", i, ".example")); a.up == "U1" {
				won++
			}
		}
		eq(t, won, 10)
		for range 1000 {
			r.ad.earn()
		}
		eq(t, r.ad.credit, creditMax)
	})
}
func TestAdaptiveNumbers(t *testing.T) {
	v := []float64{}
	eq(t, quantile(v, .95), -1.)
	for i := range 100 {
		v = append(v, float64(i+1))
	}
	eq(t, quantile(v, .95), 95.)
	eq(t, quantile(v, .99), 99.)
	eq(t, quantile(v[:20], .95), 19.)
	eq(t, quantile(v[:1], .99), 1.)
	near := func(got, want float64, what ...any) {
		t.Helper()
		if math.Abs(got-want) > 1e-9 {
			t.Fatal(what, got, want)
		}
	}
	now := time.Now()
	for _, n := range []int{0, 19, 20, 99, 100, 200, 450} {
		p := &peer{}
		var ew, ji, prev float64
		var ring []float64
		for i := range n {
			x := float64(10 + i*7%50)
			if i == 0 {
				ew = x
			} else {
				ji = .8*ji + .2*math.Abs(x-prev)
			}
			ew += (x - ew) * .2
			prev = x
			ring = append(ring, x)
			p.note(x, nil, now)
		}
		ring = ring[max(0, n-200):]
		s := p.stats(now)
		eq(t, s.n, len(ring), n)
		near(s.jitter, ji, n)
		if n == 0 {
			eq(t, cand{p: p}.view(now).kind, unknown, "leer ist nicht schnell")
			eq(t, s.limit(0), askTimeout)
			eq(t, s.hedge(), 50*ms)
			continue
		}
		o := append([]float64{}, ring...)
		sort.Float64s(o)
		p95, p99 := quantile(o, .95), quantile(o, .99)
		near(s.p95, p95, n)
		near(s.p99, p99, n)
		want := ew + 1
		if n >= 100 {
			want = .6*ew + .3*p95 + .1*p99 + .25*ji + 1
		} else if n >= 20 {
			want = .7*ew + .3*p95 + .25*ji + 1
		}
		near(s.score(.1), want*1.5, n)
		if n < 20 {
			eq(t, s.limit(0), askTimeout)
		}
	}
	eq(t, stat{n: 20, p95: 5}.hedge(), 10*ms)
	eq(t, stat{n: 20, p95: 900}.hedge(), 150*ms)
	eq(t, stat{n: 20, p95: 20}.limit(0), 300*ms)
	eq(t, stat{n: 20, p95: 100}.limit(0), 400*ms)
	eq(t, stat{n: 20, p95: 60, jitter: 100}.limit(0), 510*ms)
	eq(t, stat{n: 20, p95: 100}.limit(1), 800*ms)
	eq(t, stat{n: 20, p95: 100}.limit(60), askTimeout)
	// höchstens eine Auswertung je Sekunde
	p := &peer{}
	p.note(10, nil, now)
	eq(t, p.stats(now).n, 1)
	p.note(10, nil, now)
	eq(t, p.stats(now.Add(900*ms)).n, 1)
	eq(t, p.stats(now.Add(time.Second)).n, 2)
}
func TestAdaptiveTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := pool(nil, after(time.Hour), after(5*ms))
		p := r.peers[0]
		p.fill(20, 100, time.Now())
		r.ad.credit = 0
		_, err, d := timed(r, "a.example")
		eq(t, err, nil)
		eq(t, d, 405*ms)
		eq(t, p.n, 21)
		eq(t, p.fail, 1)
		eq(t, time.Duration(r.wait.Load()), time.Duration(0), "gemeinsame Frist unberührt")
		// seine Frist verdoppelt sich, der Nächste hilft trotzdem nach der einfachen; nach drei Niederlagen ist er zurückgestellt
		eq(t, p.back, 1)
		var seen []time.Duration
		for range 5 {
			r.ad.credit = 0
			_, err, d := timed(r, "b.example")
			eq(t, err, nil)
			seen = append(seen, d)
		}
		eq(t, fmt.Sprint(seen), "[405ms 105ms 105ms 5ms 5ms]")
		eq(t, p.fail, 1, "abgebrochene Versuche sind keine Messung")
		a, _, _ := timed(r, "c.example")
		eq(t, a.up, "U1", "gewechselt")
		p.note(100, nil, time.Now())
		eq(t, p.back, 0)
		// von Hand gesetzte Frist gilt unverändert; nach Ruhe wieder die volle
		for _, x := range []struct {
			timeout int
			sleep   time.Duration
			want    time.Duration
		}{{1, 0, time.Second}, {0, 2 * time.Minute, askTimeout}} {
			r := pool(func(c *Config) { c.Timeout, c.Failover = x.timeout, false }, after(time.Hour))
			r.peers[0].fill(20, 100, time.Now())
			time.Sleep(x.sleep)
			_, err, d := timed(r, "a.example")
			eq(t, err != nil, true)
			eq(t, d, x.want)
		}
		// feste IP antwortet nicht: innerhalb der kurzen Frist bleibt Zeit für den Namen
		fixed := after(time.Hour)
		fixed.deaf = true
		r = pool(nil, after(0), after(time.Hour))
		r.ad.credit = 0
		r.peers[0].x = &pinned{fixed: fixed, named: after(20 * ms), wait: askTimeout}
		r.peers[0].fill(20, 100, time.Now())
		_, err, d = timed(r, "a.example")
		eq(t, err, nil)
		eq(t, d, 220*ms)
		time.Sleep(2 * time.Hour) // der taube Transport endet
	})
}
func TestAdaptiveChoice(t *testing.T) {
	now := time.Now()
	r := wired(pool(nil, after(0), after(0), after(0)))
	l := candidates(r.peers)
	first := func(at time.Duration) string { return r.ad.rank(l, true, now.Add(at))[0].name }
	eq(t, first(0), "U0", "unbekannt: eingestellte Reihenfolge")
	r.peers[0].fill(30, 30, now)
	r.peers[1].fill(30, 27, now)
	eq(t, first(2*time.Second), "U0")
	eq(t, first(4*time.Second), "U0")
	eq(t, first(6*time.Second), "U0", "10 % reichen nicht")
	r.peers[2].fill(30, 15, now)
	eq(t, first(8*time.Second), "U0", "erst einmal besser")
	eq(t, first(8*time.Second+500*ms), "U0", "dieselbe Auswertung")
	eq(t, first(10*time.Second), "U2")
	r.peers[2].note(0, errors.New("x"), now.Add(11*time.Second))
	r.peers[2].note(0, errors.New("x"), now.Add(11*time.Second))
	eq(t, first(11*time.Second), "U1", "Ausfall: sofort")
	// nach dem Ausfall erst zurück, wenn eine Probe gelungen ist
	for i := range 40 {
		eq(t, first(20*time.Second+time.Duration(i)*time.Minute/2), "U1")
	}
	at := 21 * time.Minute
	r.peers[2].probe, r.peers[2].probeAt = 10, now.Add(at)
	first(at)
	eq(t, first(at+2*time.Second), "U2")
	// Umsortieren behält Messwerte, eine neue Adresse nicht
	c := r.c.clone()
	c.Upstreams = []Upstream{r.peers[1].u, r.peers[0].u, r.peers[2].u}
	c.Upstreams[2].Addr = "9.9.9.77"
	r.apply(c, false)
	eq(t, r.peers[0].n, 30)
	eq(t, r.peers[1].n, 30)
	eq(t, r.peers[2].n, 0)
	r.apply(c, true)
	eq(t, r.peers[0].n, 0, "Netzwechsel")
}
func TestAdaptiveProbes(t *testing.T) {
	yes := func() bool { return true }
	run := func(r *Resolvers, d time.Duration, ready func() bool) {
		for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(5 * time.Second) {
			r.tick(context.Background(), time.Now(), ready)
		}
	}
	total := func(r *Resolvers) (n int64) {
		for _, p := range r.peers {
			n += p.x.(*sim).probe.Load()
		}
		return
	}
	synctest.Test(t, func(t *testing.T) {
		r := pool(nil, after(20*ms), after(5*ms), broken(5*ms))
		timed(r, "a.example")
		run(r, 4*time.Minute, yes)
		eq(t, r.peers[1].x.(*sim).probe.Load() > 0 && r.peers[2].x.(*sim).probe.Load() > 0, true)
		if n := total(r); n > 5 {
			t.Fatal("zu viele Proben", n)
		}
		p := r.peers[1]
		eq(t, p.n, 0, "nicht in den Nutzerwerten")
		eq(t, len(p.ring), 0)
		eq(t, p.errs+r.peers[2].errs, 0)
		eq(t, r.peers[2].resting(time.Now()), false)
		eq(t, p.probe, 5.)
		run(r, 6*time.Minute, yes) // der Favorit wird als Maßstab mitgemessen, dann gewinnt der schnellere
		for i := range 3 {
			timed(r, fmt.Sprint("b", i, ".example"))
			time.Sleep(2 * time.Second)
		}
		eq(t, r.ad.fav == p, true)
		time.Sleep(6 * time.Minute)
		eq(t, cand{p: r.peers[2]}.view(time.Now()).kind, unknown)
		eq(t, cand{p: p}.view(time.Now()).probe, -1., "nach fünf Minuten verworfen")
	})
	for name, x := range map[string]struct {
		set   func(r *Resolvers)
		ready bool
	}{
		"gestoppt":     {func(*Resolvers) {}, false},
		"Failover aus": {func(r *Resolvers) { r.c.Failover = false }, true},
		"Router":       {func(r *Resolvers) { r.c.Custom = false }, true},
		"ein Ziel":     {func(r *Resolvers) { r.peers = r.peers[:1] }, true},
		"alter Modus":  {func(r *Resolvers) { r.c.Strategy = "auto" }, true},
	} {
		synctest.Test(t, func(t *testing.T) {
			r := pool(nil, after(ms), after(ms))
			x.set(r)
			run(r, 10*time.Minute, func() bool { return x.ready })
			eq(t, total(r), int64(0), name)
		})
	}
	// Wechsel, Halt und Dienstende während einer Probe: Ergebnis verworfen, nichts läuft weiter
	for i, stop := range []func(r *Resolvers, end func()){
		func(r *Resolvers, _ func()) { r.apply(r.c, false) },
		func(r *Resolvers, _ func()) { r.ad.halt() },
		func(_ *Resolvers, end func()) { end() },
	} {
		synctest.Test(t, func(t *testing.T) {
			b := after(time.Second)
			b.deaf = true
			r := wired(pool(nil, after(ms), b))
			for _, p := range r.peers {
				r.c.Upstreams = append(r.c.Upstreams, p.u)
			}
			r.peers[0].fill(30, 1, time.Now())
			ctx, end := context.WithCancel(context.Background())
			defer end()
			p := r.peers[1]
			for b.probe.Load() == 0 {
				r.tick(ctx, time.Now(), yes)
				time.Sleep(100 * ms)
			}
			eq(t, r.ad.running, true, i)
			stop(r, end)
			synctest.Wait()
			eq(t, r.ad.running, false, i)
			time.Sleep(2 * time.Second)
			eq(t, p.probeAt.IsZero(), true, i)
		})
	}
}

// Änderungen der Einstellungen während vieler Anfragen; für -race.
func TestAdaptiveBusy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := wired(pool(nil, after(20*ms), after(70*ms), after(5*ms)))
		for _, p := range r.peers {
			r.c.Upstreams = append(r.c.Upstreams, p.u)
		}
		done := make(chan bool)
		for g := range 20 {
			go func() {
				for i := range 100 {
					if _, err, _ := timed(r, fmt.Sprint("g", g, "n", i, ".example")); err != nil {
						t.Error(err)
					}
				}
				done <- true
			}()
		}
		go func() {
			for i := range 50 {
				c := r.c.clone()
				c.Upstreams[0], c.Upstreams[i%3] = c.Upstreams[i%3], c.Upstreams[0]
				r.apply(c, false)
				r.tick(context.Background(), time.Now().Add(time.Duration(i)*time.Minute), func() bool { return true })
				r.rows()
				time.Sleep(37 * ms)
			}
			done <- true
		}()
		for range 21 {
			<-done
		}
		r.ad.halt()
	})
}

// Über den ganzen Dienst: lokale Antworten kosten nichts, gleiche Fragen teilen sich ein Rennen.
func TestAdaptiveServer(t *testing.T) {
	t.Parallel()
	slow := newFake(t, func(q, m *dns.Msg) { time.Sleep(150 * time.Millisecond); normalAnswers(q, m) })
	quick := newFake(t, normalAnswers)
	s, a := server(t, func(c *Config) {
		c.Strategy = "adaptive"
		c.Rewrites = []Rewrite{{ID: "r", Domain: "eigen.example", Type: "A", Value: "192.0.2.77", TTL: 60, On: true}}
	}, "||ads.example^", slow, quick)
	ch := make(chan bool)
	for range 20 {
		go func() { ask(t, a, "same.example", dns.TypeA); ch <- true }()
	}
	for range 20 {
		<-ch
	}
	eq(t, slow.n.Load(), int64(1))
	eq(t, quick.n.Load(), int64(1))
	ask(t, a, "same.example", dns.TypeA)
	ask(t, a, "x.ads.example", dns.TypeA)
	ask(t, a, "eigen.example", dns.TypeA)
	ask(t, a, "drucker", dns.TypeA)
	eq(t, slow.n.Load()+quick.n.Load(), int64(2), "keine externen Aufträge")
	eq(t, s.res.ad.credit, 1)
	// gespeichert und wieder geladen; die anderen Modi bleiben gültig
	for _, m := range []string{"priority", "auto", "parallel", "balance", "adaptive"} {
		dir := t.TempDir()
		c := defaults()
		c.Strategy = m
		eq(t, c.check(), nil)
		eq(t, put(dir+"/adblock"+ext, kindAdblock, c), nil)
		n, err := loadConfig(dir)
		eq(t, err, nil)
		eq(t, n.Strategy, m)
	}
	eq(t, defaults().Strategy, "priority")
}

// Aufwand je Auftrag ohne Netz, damit nur die Auswahl zählt.
func BenchmarkAdaptive(b *testing.B) {
	for _, mode := range []string{"auto", "parallel", "adaptive", plus} {
		b.Run(mode, func(b *testing.B) {
			r := pool(func(c *Config) { c.Strategy = mode }, after(0), after(0), after(0))
			for _, p := range r.peers {
				p.fill(200, 10, time.Now())
			}
			q := question("a.example.", dns.TypeA)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := r.ask(context.Background(), q); err != nil {
					b.Fatal(err)
				}
			}
			runtime.KeepAlive(r)
		})
	}
}
