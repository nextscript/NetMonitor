package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

// plusPool: wie pool, aber mit adaptive-plus und festem Zufall.
func plusPool(set func(c *Config), l ...*sim) *Resolvers {
	r := pool(func(c *Config) {
		c.Strategy = plus
		if set != nil {
			set(c)
		}
	}, l...)
	r.ad.g.rnd = func() float64 { return .5 }
	return r
}
func hits(l ...*sim) (s string) {
	for _, x := range l {
		s += fmt.Sprint(x.n.Load(), " ")
	}
	return
}

func TestPlusTuning(t *testing.T) {
	old := defaults().clone()
	eq(t, old.Strategy, "priority", "Voreinstellung unverändert")
	b, _ := json.Marshal(old)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	delete(m, "adaptive") // Einstellungen einer älteren Version
	b, _ = json.Marshal(m)
	c := &Config{}
	eq(t, json.Unmarshal(b, c), nil)
	c.fill()
	eq(t, c.check(), nil)
	eq(t, c.Adaptive, Tuning{})
	f := c.Adaptive.full()
	for _, x := range tunings {
		eq(t, *x.at(&f), x.def, x.name)
		eq(t, x.min <= x.def && x.def <= x.max, true, x.name)
	}
	b, _ = json.Marshal(f)
	_ = json.Unmarshal(b, &m)
	n := 0
	for _, x := range tunings {
		if _, ok := m[x.name]; ok {
			n++
		}
	}
	eq(t, n, len(tunings), "jede Stellschraube heißt in der Datei wie in der Tabelle")
	c.Adaptive = Tuning{HedgeMin: 9999, HedgeMax: 20, Parallel: 50, DeadlineMax: 99999, OpenMin: 100, OpenMax: 3}
	eq(t, c.check(), nil)
	f = c.Adaptive.full()
	eq(t, fmt.Sprint(f.HedgeMin, f.HedgeMax, f.HedgeCold, f.Parallel, f.DeadlineMax, f.OpenMin, f.OpenMax), "1000 1000 1000 3 6000 100 100")
	c.Strategy = plus
	eq(t, c.check(), nil)
	c.Strategy = "plus"
	eq(t, c.check() != nil, true)
}

func TestPlusDelay(t *testing.T) {
	f := Tuning{}.full()
	x := racer{view: view{s: stat{n: 200, ewma: 20, p50: 20, p95: 26, jitter: 2}}, last: 20}
	eq(t, x.delay(&f), 28*ms, "ruhig: P95 + Jitter")
	x.last, x.s.ewma = 40, 40
	eq(t, x.delay(&f) < 26*ms, true, "wird langsamer")
	eq(t, x.delay(&f) >= 22*ms, true)
	x.last, x.s.ewma, x.behind = 20, 20, true
	eq(t, x.delay(&f), 22*ms, "verlor gerade: P50 + Jitter")
	x.behind, x.loss = false, .1
	eq(t, x.delay(&f), 28*ms)
	x.loss = .3
	eq(t, x.delay(&f), 22*ms, "Verluste")
	x.loss, x.idle = 0, true
	eq(t, x.delay(&f), 60*ms, "Verbindung muss neu aufgebaut werden")
	x.idle, x.s.p95 = false, 900
	eq(t, x.delay(&f), 62*ms, "schwerer Schwanz")
	eq(t, (&racer{}).delay(&f), 50*ms, "kalt")
	f.HedgeMin, f.HedgeMax = 70, 80
	eq(t, x.delay(&f), 70*ms)
	x.s = stat{n: 20, ewma: 200, p50: 200, p95: 220}
	x.last = 200
	eq(t, x.delay(&f), 80*ms)
}

func TestPlusFailover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // stabil: keine Zweitanfrage
		a, b := after(12*ms), after(18*ms)
		r := plusPool(nil, a, b)
		for i := range 300 {
			_, err, _ := timed(r, fmt.Sprint("n", i))
			eq(t, err, nil)
		}
		eq(t, hits(a, b), "300 0 ")
	})
	synctest.Test(t, func(t *testing.T) { // zwei schweigen: der dritte folgt nach zwei Wartezeiten
		a, b, c := after(time.Hour), after(time.Hour), after(12*ms)
		r := plusPool(nil, a, b, c)
		r.ad.mu.Lock()
		r.ad.sync(r.c, time.Now())
		r.ad.g.credit = 5
		r.ad.mu.Unlock()
		x, err, d := timed(r, "a")
		eq(t, err, nil)
		eq(t, x.up, "U2")
		eq(t, d, 112*ms)
		eq(t, hits(a, b, c), "1 1 1 ")
	})
	synctest.Test(t, func(t *testing.T) { // zwei klare Fehler: sofort weiter
		a, b, c := broken(3*ms), broken(4*ms), after(12*ms)
		_, err, d := timed(plusPool(nil, a, b, c), "a")
		eq(t, err, nil)
		eq(t, d, 19*ms)
	})
	synctest.Test(t, func(t *testing.T) { // der vierte ersetzt den ältesten überfälligen: nie mehr als drei zugleich
		l := []*sim{after(time.Hour), after(time.Hour), after(time.Hour), after(12 * ms)}
		_, err, d := timed(plusPool(nil, l...), "a")
		eq(t, err, nil)
		eq(t, d < 700*ms, true, d)
		eq(t, l[3].n.Load(), int64(1))
	})
	synctest.Test(t, func(t *testing.T) { // NXDOMAIN ist eine gültige Antwort und schadet dem Resolver nicht
		a, b := rcode(5*ms, dns.RcodeNameError), after(5*ms)
		r := plusPool(nil, a, b)
		for i := range 20 {
			x, err, _ := timed(r, fmt.Sprint("n", i))
			eq(t, err, nil)
			eq(t, x.m.Rcode, dns.RcodeNameError)
		}
		eq(t, hits(a, b), "20 0 ")
		eq(t, r.peers[0].brk.open, false)
	})
	synctest.Test(t, func(t *testing.T) { // vom Anbieter gesperrt: wird nicht umgangen
		a, b := rcode(5*ms, dns.RcodeRefused, 15), after(5*ms)
		x, err, _ := timed(plusPool(nil, a, b), "a")
		eq(t, err, nil)
		eq(t, x.m.Rcode, dns.RcodeRefused)
		eq(t, b.n.Load(), int64(0))
	})
	synctest.Test(t, func(t *testing.T) { // lehnt uns grundlos ab: zählt als Ausfall
		a, b := rcode(5*ms, dns.RcodeRefused), after(5*ms)
		r := plusPool(nil, a, b)
		for i := range 5 {
			x, err, _ := timed(r, fmt.Sprint("n", i))
			eq(t, err, nil)
			eq(t, x.m.Rcode, dns.RcodeSuccess)
		}
		eq(t, r.peers[0].brk.open, true)
		eq(t, hits(a, b), "1 5 ")
	})
	synctest.Test(t, func(t *testing.T) { // ohne Failover wird nie ein anderer gefragt, auch nicht bei Wiederholungen
		a, b := broken(5*ms), after(5*ms)
		_, err, _ := timed(plusPool(func(c *Config) { c.Failover = false }, a, b), "a")
		eq(t, err != nil, true)
		eq(t, b.n.Load(), int64(0))
	})
	synctest.Test(t, func(t *testing.T) { // Verlierer werden abgebrochen, es bleibt nichts hängen (synctest prüft das am Ende)
		a, b := after(10*time.Minute), after(12*ms)
		_, err, _ := timed(plusPool(nil, a, b), "a")
		eq(t, err, nil)
	})
}

// Verschlüsselung und Filterart gibt der erste vor; daran ändern Ausfall, Wiederholung und Auto-Auswahl nichts.
func TestPlusPrivacy(t *testing.T) {
	for _, auto := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a, b, c, d := broken(5*ms), after(5*ms), after(5*ms), after(9*ms)
			r := plusPool(nil, a, b, c, d)
			for i, u := range []string{"https://a.example/dns-query", "9.9.9.9", "https://c.example/dns-query", "tls://d.example"} {
				r.peers[i].u.Addr = u
			}
			r.peers[2].u.Policy = "ads"
			plain := after(ms)
			r.router = &peer{u: r.router.u, x: plain}
			for i := range 50 {
				if auto {
					r.ad.mu.Lock()
					r.ad.g.auto, r.ad.g.since, r.ad.g.calm = true, time.Now(), time.Now()
					r.ad.mu.Unlock()
				}
				x, err, _ := timed(r, fmt.Sprint("n", i))
				eq(t, err, nil)
				eq(t, x.up, "U3")
				time.Sleep(time.Second)
			}
			eq(t, hits(b, c, plain), "0 0 0 ")
		})
	}
}

func TestPlusBreaker(t *testing.T) {
	f := Tuning{}.full()
	now := time.Unix(1e9, 0)
	b := breaker{well: now}
	var s []time.Duration
	for range 6 {
		b.trip(now, &f, .5)
		b.trip(now.Add(time.Second), &f, .5) // Nachzügler verlängern nicht
		s = append(s, b.till.Sub(now))
		now = b.till
	}
	eq(t, fmt.Sprint(s), "[5s 10s 20s 40s 1m0s 1m0s]")
	b.shut(now)
	b.trip(now.Add(35*time.Second), &f, 0) // drei Stufen vergessen, Streuung nach unten
	eq(t, b.till.Sub(now.Add(35*time.Second)), 32*time.Second)
	b.shut(now)
	b.trip(now.Add(time.Hour), &f, 1)
	eq(t, b.till.Sub(now.Add(time.Hour)), 6*time.Second)

	synctest.Test(t, func(t *testing.T) { // Ausfall, Pause, Erholung durch eine Probe
		var dead atomic.Bool
		dead.Store(true)
		a := &sim{plan: func(*dns.Msg) (time.Duration, func(*dns.Msg), error) {
			if dead.Load() {
				return time.Hour, nil, nil
			}
			return 10 * ms, nil, nil
		}}
		b := after(30 * ms)
		r := plusPool(nil, a, b)
		r.peers[0].fill(100, 10, time.Now())
		r.peers[1].fill(100, 30, time.Now())
		step := func(n int) (top time.Duration) {
			for i := range n {
				_, err, d := timed(r, fmt.Sprint("n", i))
				eq(t, err, nil)
				top = max(top, d)
				time.Sleep(200 * ms)
				if i%25 == 0 {
					r.tick(context.Background(), time.Now(), func() bool { return true })
				}
			}
			return
		}
		step(10)
		eq(t, r.peers[0].brk.open, true)
		n := a.n.Load()
		eq(t, n <= 4, true, n)
		eq(t, step(100), 30*ms, "der Ausgefallene hält niemanden mehr auf")
		eq(t, a.n.Load(), n, "und wird nicht mehr mit echten Fragen belästigt")
		dead.Store(false)
		step(400)
		eq(t, r.peers[0].brk.open, false)
		eq(t, step(5), 10*ms)
	})
	synctest.Test(t, func(t *testing.T) { // alle ausgefallen: trotzdem fragen
		a := after(10 * ms)
		r := plusPool(nil, a, after(20*ms))
		for _, p := range r.peers {
			p.brk = breaker{open: true, till: time.Now().Add(time.Hour)}
		}
		_, err, d := timed(r, "a")
		eq(t, err, nil)
		eq(t, d, 10*ms)
		eq(t, r.peers[0].brk.open, false)
	})
}

func TestPlusProbes(t *testing.T) {
	count := func(gap time.Duration, dead bool) (probes int64) {
		synctest.Test(t, func(t *testing.T) {
			l := []*sim{after(10 * ms), after(20 * ms), after(30 * ms)}
			if dead {
				l[1] = after(time.Hour)
			}
			r := plusPool(nil, l...)
			next := time.Now()
			for range 720 { // eine Stunde
				for gap > 0 && !next.After(time.Now()) {
					_, _, _ = timed(r, "a")
					next = next.Add(gap)
				}
				time.Sleep(5 * time.Second)
				r.tick(context.Background(), time.Now(), func() bool { return true })
			}
			for _, x := range l {
				probes += x.probe.Load()
			}
		})
		return
	}
	idle, low, busy, dead := count(0, false), count(30*time.Second, false), count(time.Second, false), count(time.Second, true)
	eq(t, idle, int64(0), "Leerlauf")
	eq(t, low >= 1 && low <= 6, true, low) // 120 Anfragen
	eq(t, busy > 2*low && busy <= 60, true, busy)
	eq(t, dead > busy && dead < 130, true, dead) // Ausgefallene: wachsender Abstand
}

func TestPlusSwing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wild := false
		a := &sim{plan: func(*dns.Msg) (time.Duration, func(*dns.Msg), error) {
			d := 20 * ms
			if wild && time.Now().Unix()%32 < 16 {
				d = 34 * ms
			}
			return d + time.Duration(rand.IntN(1000))*time.Microsecond, nil, nil
		}}
		r := plusPool(nil, a, after(100*ms))
		c := r.c
		run := func(d time.Duration) {
			for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * ms) {
				_, err, _ := timed(r, "a")
				eq(t, err, nil)
			}
		}
		run(time.Minute)
		eq(t, r.swinging(), false)
		wild = true
		run(time.Minute)
		eq(t, r.swinging(), true)
		eq(t, c.Strategy, plus, "Einstellung unberührt")
		eq(t, r.ad.g.flips, 1)
		wild = false
		run(50 * time.Second)
		eq(t, r.swinging(), true, "erst nach ruhiger Zeit zurück")
		for n := 0; r.swinging() && n < 100; n++ {
			run(time.Second)
		}
		eq(t, r.swinging(), false)
		eq(t, r.ad.g.flips, 2)
		wild = true
		run(115 * time.Second)
		eq(t, r.swinging(), false, "Sperre nach der Rückkehr")
		run(65 * time.Second)
		eq(t, r.swinging(), true)
		r.ad.halt()
		eq(t, r.swinging(), false, "nach einem Netzwechsel wieder die eigene Strategie")
	})
}

func TestPlusDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // beide Ersatzresolver ungewöhnlich langsam: die Frist wächst mit
		a, b := after(2900*ms), after(2700*ms)
		r := plusPool(func(c *Config) { c.Adaptive.Retries, c.Adaptive.Parallel = 1, 3 }, a, b)
		for _, p := range r.peers {
			p.fill(100, 200, time.Now())
		}
		_, err, d := timed(r, "a")
		eq(t, err, nil, d)
		eq(t, d > 2500*ms && d < 3*time.Second, true, d)
	})
	synctest.Test(t, func(t *testing.T) { // niemand antwortet: Schluss spätestens an der äußersten Grenze
		l := []*sim{after(time.Hour), after(time.Hour), after(time.Hour)}
		r := plusPool(nil, l...)
		for _, p := range r.peers {
			p.fill(100, 200, time.Now())
		}
		_, err, d := timed(r, "a")
		eq(t, err != nil, true)
		eq(t, d <= 4*time.Second, true, d)
		n := l[0].n.Load() + l[1].n.Load() + l[2].n.Load()
		eq(t, n <= 9, true, n)
	})
	synctest.Test(t, func(t *testing.T) { // übergeordnete Frist und Abbruch gelten sofort
		r := plusPool(nil, after(time.Hour), after(time.Hour))
		ctx, stop := context.WithTimeout(context.Background(), 700*ms)
		defer stop()
		at := time.Now()
		_, err := r.ask(ctx, question("a.", dns.TypeA))
		eq(t, err != nil, true)
		eq(t, time.Since(at), 700*ms)
	})
	synctest.Test(t, func(t *testing.T) { // Frist von Hand: keine Verlängerung, keine Wiederholung
		a := after(time.Hour)
		r := plusPool(func(c *Config) { c.Timeout, c.Failover = 1, false }, a)
		_, err, d := timed(r, "a")
		eq(t, err != nil, true)
		eq(t, d, time.Second)
		eq(t, a.n.Load(), int64(1))
	})
}

// Zufällige Resolver und Einstellungen: immer ein Ende innerhalb der Grenze, nie zu viele zugleich, immer eine Antwort, wenn einer gesund ist.
func TestPlusRandom(t *testing.T) {
	for seed := range uint64(300) {
		synctest.Test(t, func(t *testing.T) {
			g := rand.New(rand.NewPCG(seed, 7))
			n := 1 + g.IntN(5)
			var l []*sim
			good := g.IntN(n + 1)
			for i := range n {
				kind := g.IntN(6)
				d := time.Duration(1+g.IntN(900)) * ms
				l = append(l, &sim{deaf: false, plan: func(*dns.Msg) (time.Duration, func(*dns.Msg), error) {
					switch {
					case i == good:
						return 20 * ms, nil, nil
					case kind == 0:
						return time.Hour, nil, nil
					case kind == 1:
						return 2 * ms, nil, context.DeadlineExceeded
					case kind == 2:
						return 3 * ms, func(m *dns.Msg) { m.Rcode, m.Answer = dns.RcodeServerFailure, nil }, nil
					}
					return d, nil, nil
				}})
			}
			r := plusPool(func(c *Config) {
				for _, x := range tunings {
					if g.IntN(3) == 0 {
						*x.at(&c.Adaptive) = x.min + g.IntN(x.max-x.min+1)
					}
				}
			}, l...)
			f := r.c.Adaptive.full()
			for i := range 60 {
				x, err, d := timed(r, fmt.Sprint("n", i))
				if d > millis(f.DeadlineMax) {
					t.Error(seed, "zu lange", d)
				}
				if good < n && (err != nil || x.m.Rcode != dns.RcodeSuccess) && f.Deadline > 5*f.Stagger {
					t.Error(seed, i, "keine Antwort trotz gesundem Resolver", err, d)
				}
				time.Sleep(time.Duration(g.IntN(2000)) * ms)
				r.tick(context.Background(), time.Now(), func() bool { return true })
			}
			r.ad.halt()
		})
	}
}
