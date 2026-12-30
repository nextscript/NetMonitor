package main

// Vergleich F gegen G mit ECHTEN DNS-Servern (Cloudflare, Quad9, AdGuard, alle ungefiltert und per DoH).
// Beide bekommen im selben Augenblick dieselbe Frage, jeder hat eigene Verbindungen. Störungen werden vor den echten Servern künstlich
// eingespielt, für beide gleich. NM_REAL=<Datei.json> [NM_ROUND=n] go test -run RealCompare .

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"math/rand/v2"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
)

type fault struct {
	drop  bool
	err   bool
	extra time.Duration
}

// layer liegt vor einem echten Server, zählt und stört.
type layer struct {
	x             upstream.Upstream
	plan          func(at time.Duration, i, try int) fault
	began         time.Time
	mu            sync.Mutex
	seen          map[string]int
	n, probe, sum atomic.Int64
}

func (l *layer) Address() string { return l.x.Address() }
func (l *layer) Close() error    { return nil }
func (l *layer) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	name := q.Question[0].Name
	if name == "example.com." {
		l.probe.Add(1)
	} else {
		l.n.Add(1)
	}
	l.sum.Add(int64(q.Len()))
	l.mu.Lock()
	l.seen[name]++
	try := l.seen[name]
	l.mu.Unlock()
	i := 0
	for _, c := range name {
		i = i*31 + int(c)
	}
	f := l.plan(time.Since(l.began), i&0xffffff, try)
	if f.err {
		return nil, errors.New("unreachable")
	}
	if f.drop {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if f.extra > 0 {
		select {
		case <-time.After(f.extra):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	l.mu.Lock()
	x := l.x
	l.mu.Unlock()
	m, err := x.Exchange(ctx, q)
	if m != nil {
		l.sum.Add(int64(m.Len()))
	}
	return m, err
}

type realRow struct {
	Scene, Mode           string
	Jobs, Fails, Timeouts int
	Lat                   []float64 // ms je Auftrag
	Tries, Probes, Bytes  int64
	Flips                 int
	Switch                float64 // s vom Beginn des Ausfalls bis zur ersten Antwort unter 150 ms, -1 ohne
	Round                 int
	WarmLat               []float64 `json:",omitempty"`
	server                *Server
	res                   *Resolvers
	layers                []*layer
	outage                time.Duration
	mu                    sync.Mutex
}

var sites = []string{"wikipedia.org", "github.com", "mozilla.org", "debian.org", "kernel.org", "python.org", "golang.org", "rust-lang.org", "archlinux.org", "ubuntu.com", "fedoraproject.org", "gnu.org", "apache.org", "nginx.org", "postgresql.org", "sqlite.org", "qt.io", "cmake.org", "llvm.org", "videolan.org", "blender.org", "gimp.org", "inkscape.org", "libreoffice.org", "openstreetmap.org", "archive.org", "bbc.co.uk", "zdf.de", "ard.de", "heise.de", "golem.de", "spiegel.de", "zeit.de", "faz.net", "dwd.de", "bahn.de", "dhl.de", "ikea.com", "lego.com", "nasa.gov", "esa.int", "cern.ch", "mit.edu", "ethz.ch", "tum.de", "nature.com", "ieee.org", "w3.org", "ietf.org", "icann.org", "ripe.net", "microsoft.com", "apple.com", "amazon.com", "netflix.com", "spotify.com", "twitch.tv", "reddit.com", "steampowered.com", "adobe.com"}

func TestRealCompare(t *testing.T) {
	file := os.Getenv("NM_REAL")
	if file == "" {
		t.Skip("nur auf Wunsch, fragt echte Server")
	}
	round := 1
	if s := os.Getenv("NM_ROUND"); s != "" {
		round = int(s[0] - '0')
	}
	c := defaults()
	c.Upstreams = []Upstream{
		{ID: "a", Name: "Cloudflare", Addr: "https://cloudflare-dns.com/dns-query", Bootstrap: []string{"1.1.1.1", "1.0.0.1"}, Policy: "none", On: true},
		{ID: "b", Name: "Quad9", Addr: "https://dns10.quad9.net/dns-query", Bootstrap: []string{"9.9.9.10", "149.112.112.10"}, Policy: "none", On: true},
		{ID: "c", Name: "AdGuard", Addr: "https://unfiltered.adguard-dns.com/dns-query", Bootstrap: []string{"94.140.14.140", "94.140.14.141"}, Policy: "none", On: true},
	}
	base := newResolvers(func() []string { return nil })
	base.c = c
	// Freigabe durch die Firewall abwarten und nebenbei nach Tempo ordnen
	var med [3]float64
	for i, u := range c.Upstreams {
		p, err := base.make(u)
		if err != nil {
			t.Fatal(err)
		}
		var v []float64
		for try := 0; len(v) < 7; try++ {
			ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
			at := time.Now()
			_, err = p.x.Exchange(ctx, question("example.org.", dns.TypeA))
			stop()
			if err == nil {
				v = append(v, float64(time.Since(at).Microseconds())/1000)
			} else if try == 0 {
				t.Log(u.Name, err)
			} else if try > 25 {
				t.Fatal(u.Name, err)
			} else {
				time.Sleep(4 * time.Second)
			}
		}
		med[i] = median(v[1:])
		t.Logf("%s: Median %.1f ms", u.Name, med[i])
		_ = p.x.Close()
	}
	sort.Slice(c.Upstreams, func(i, k int) bool { return med[c.Upstreams[i].ID[0]-'a'] < med[c.Upstreams[k].ID[0]-'a'] })

	s := time.Second
	lost := func(share float64) func(int, time.Duration, int, int) fault {
		return func(p int, _ time.Duration, i, try int) fault {
			return fault{drop: draw(p+10*try+100*round, i, "real") < share}
		}
	}
	out := func(n int, from, to time.Duration, slow time.Duration) func(int, time.Duration, int, int) fault {
		return func(p int, at time.Duration, _, _ int) fault {
			if p < n {
				return fault{drop: at >= from && at < to}
			}
			return fault{extra: slow}
		}
	}
	scenes := []struct {
		name   string
		gap    time.Duration
		plan   func(p int, at time.Duration, i, try int) fault
		outage time.Duration
		change time.Duration
		burst  bool
		cache  bool
	}{
		{name: "Stabil, normales Volumen", gap: 300 * ms},
		{name: "Geringes Volumen", gap: 3 * s},
		{name: "Hohes Volumen", gap: 60 * ms},
		{name: "Hohe Latenz (+150 ms)", gap: 300 * ms, plan: func(int, time.Duration, int, int) fault { return fault{extra: 150 * ms} }},
		{name: "Stark schwankend", gap: 300 * ms, plan: func(p int, _ time.Duration, i, try int) fault {
			return fault{extra: time.Duration(12 * float64(ms) * math.Exp(.9*math.Sqrt(-2*math.Log(1-draw(p+10*try, i, "u")))*math.Cos(2*math.Pi*draw(p+10*try, i, "v"))))}
		}},
		{name: "Paketverlust 10 %", gap: 300 * ms, plan: lost(.1)},
		{name: "Ausfall eines Resolvers", gap: 300 * ms, plan: out(1, 20*s, time.Hour, 0), outage: 20 * s},
		{name: "Ausfall und Erholung", gap: 300 * ms, plan: out(1, 15*s, 30*s, 0), outage: 15 * s},
		{name: "Zwei Ausfälle zugleich", gap: 300 * ms, plan: out(2, 20*s, 40*s, 0), outage: 20 * s},
		{name: "Ausfall, Ersatz langsam (+450 ms)", gap: 300 * ms, plan: out(1, 20*s, 40*s, 450*ms)},
		{name: "Leerlauf und Lastspitzen", gap: 0, burst: true},
		{name: "Netzwechsel", gap: 300 * ms, change: 25 * s, plan: func(_ int, at time.Duration, _, _ int) fault { return fault{err: at >= 25*s && at < 26*s} }},
		{name: "Lokaler Cache kalt und warm", gap: 300 * ms, cache: true},
	}
	var all []*realRow
	var wg sync.WaitGroup
	for k, x := range scenes {
		var pair []*realRow
		for _, mode := range []string{"adaptive", plus} {
			row := &realRow{Scene: x.name, Mode: map[string]string{"adaptive": "F", plus: "G"}[mode], Switch: -1, Round: round, outage: x.outage}
			n := c.clone()
			n.Strategy, n.Prefetch, n.Optimistic, n.Stale = mode, false, false, false
			r := newResolvers(func() []string { return nil })
			r.c = n
			for i, u := range n.Upstreams {
				p, err := r.make(u)
				if err != nil {
					t.Fatal(err)
				}
				defer p.x.Close()
				plan := x.plan
				if plan == nil {
					plan = func(int, time.Duration, int, int) fault { return fault{} }
				}
				l := &layer{x: p.x, seen: map[string]int{}, plan: func(at time.Duration, k, try int) fault { return plan(i, at, k, try) }}
				row.layers = append(row.layers, l)
				p.x = l
				r.peers = append(r.peers, p)
			}
			row.res = r
			row.server = &Server{res: r, cache: newCache(4 << 20), flights: map[cacheKey]*flight{}, pre: make(chan cacheKey, 64)}
			row.server.cfg.Store(n)
			pair = append(pair, row)
			all = append(all, row)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(k) * 23 * ms)
			began := time.Now()
			for _, row := range pair {
				for _, l := range row.layers {
					l.began = began
				}
			}
			var jobs sync.WaitGroup
			tick := time.NewTicker(5 * s)
			defer tick.Stop()
			done := make(chan struct{})
			go func() {
				for {
					select {
					case <-done:
						return
					case <-tick.C:
						for _, row := range pair {
							row.res.tick(context.Background(), time.Now(), func() bool { return true })
						}
					}
				}
			}()
			ask := func(i int) {
				kind := dns.TypeA
				name := sites[(i*7+k*13+round*17)%len(sites)]
				if i%len(sites) != i { // andere Fragen, damit nicht alles aus dem Cache der Anbieter kommt
					kind = []uint16{dns.TypeAAAA, dns.TypeMX, dns.TypeTXT, dns.TypeNS, dns.TypeSOA, dns.TypeCAA}[(i/len(sites)-1)%6]
				}
				warm := false
				if x.cache {
					name, kind, warm = sites[i%20], dns.TypeA, i >= 40
				}
				order := rand.Perm(2)
				for _, o := range order {
					row := pair[o]
					jobs.Add(1)
					go func() {
						defer jobs.Done()
						ctx, stop := context.WithTimeout(context.Background(), 8*s)
						defer stop()
						at := time.Now()
						var err error
						if x.cache {
							_, _, err = row.server.lookup(ctx, row.server.cfg.Load(), asked{name: name, typ: kind}, at, &Entry{}, &note{})
						} else {
							_, err = row.server.fetch(ctx, cacheKey{name, kind, false, false}, false)
						}
						d := float64(time.Since(at).Microseconds()) / 1000
						row.mu.Lock()
						defer row.mu.Unlock()
						row.Jobs++
						if warm {
							row.WarmLat = append(row.WarmLat, d)
						} else {
							row.Lat = append(row.Lat, d)
						}
						if err != nil {
							row.Fails++
							if timedOut(err) {
								row.Timeouts++
							}
						}
						if e := time.Since(began); err == nil && row.outage > 0 && at.Sub(began) >= row.outage && row.Switch < 0 && d < 150 {
							row.Switch = (e - row.outage).Seconds()
						}
					}()
				}
			}
			if x.burst {
				for w := range 3 {
					for i := range 40 {
						ask(w*40 + i)
					}
					time.Sleep(20 * s)
				}
			} else {
				changed := false
				for i := 0; time.Since(began) < 50*s; i++ {
					if x.change > 0 && !changed && time.Since(began) >= x.change {
						changed = true
						for _, row := range pair { // wie apply nach einem Netzwechsel: neue Verbindungen, keine Messwerte
							row.res.mu.Lock()
							for n, p := range row.res.peers {
								f, err := base.make(p.u)
								if err != nil {
									t.Error(err)
									continue
								}
								l := p.x.(*layer)
								l.mu.Lock()
								l.x = f.x
								l.mu.Unlock()
								row.res.peers[n] = &peer{u: p.u, x: l}
							}
							row.res.mu.Unlock()
							row.res.ad.halt()
						}
					}
					ask(i)
					time.Sleep(time.Until(began.Add(time.Duration(i+1) * x.gap)))
				}
			}
			jobs.Wait()
			close(done)
			for _, row := range pair {
				for _, l := range row.layers {
					row.Tries, row.Probes, row.Bytes = row.Tries+l.n.Load(), row.Probes+l.probe.Load(), row.Bytes+l.sum.Load()
				}
				row.res.ad.halt()
				row.Flips = row.res.ad.g.flips
			}
		}()
	}
	wg.Wait()
	b, _ := json.Marshal(map[string]any{"median": med, "rows": all})
	if err := os.WriteFile(file, b, 0o644); err != nil {
		t.Fatal(err)
	}
}
