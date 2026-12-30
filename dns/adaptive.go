package main

import (
	"context"
	"errors"
	"math"
	"math/rand/v2"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
)

// Strategie „Adaptiv – Niedrige Latenz“: der schnellste stabile Resolver zuerst; braucht er ungewöhnlich lange,
// bekommt genau ein zweiter dieselbe Frage. Startwerte, siehe TestAdaptiveCompare für den Vergleich.
const (
	hedgeMin, hedgeCold, hedgeMax = 10., 50., 150. // ms bis zur Zweitanfrage
	tightMin                      = 300.           // ms, kürzeste Frist je Versuch
	enough                        = 20             // Erfolge, ab denen P95 gilt
	few                           = 5              // darunter zählt eine frische Probe mehr
	idleAfter                     = time.Minute    // danach wieder die volle Frist: die Verbindung ist vielleicht zu
	probeValid                    = 5 * time.Minute
	probeAgain                    = 4 * time.Minute
	userValid                     = 30 * time.Minute // ältere Messungen nur, wenn es keine Probe gibt
	errHalf                       = 5 * time.Minute  // Halbwertszeit der Fehlerquote eines Resolvers, der nicht mehr gefragt wird
	creditMax, creditCost         = 50, 10           // Zehntel-Gutschriften: ein Auftrag bringt 1, eine Zweitanfrage kostet 10
	suspicious                    = 3                // so oft verloren: nachmessen; hintereinander: wechseln, bevor das Budget leer ist
)

// stat ist eine unveränderliche Auswertung der Messwerte eines Resolvers.
type stat struct {
	n                      int // erfolgreiche Messungen im Ring
	ewma, p95, p99, jitter float64
	p50, recent, spread    float64 // nur für adaptive-plus: Median insgesamt und der letzten 20, Abstand der Viertel
}

// quantile: kleinster Wert, unter dem mindestens der Anteil p liegt; -1 ohne Werte.
func quantile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return -1
	}
	return sorted[max(int(math.Ceil(p*float64(len(sorted))-1e-9))-1, 0)]
}

// score: kleiner ist besser; nur mit n > 0 sinnvoll.
func (s stat) score(errs float64) float64 {
	b := s.ewma
	switch {
	case s.n >= 100:
		b = .6*s.ewma + .3*s.p95 + .1*s.p99 + .25*s.jitter
	case s.n >= enough:
		b = .7*s.ewma + .3*s.p95 + .25*s.jitter
	}
	return (b + 1) * (1 + 5*errs)
}

// hedge: so lange hat der Erste Zeit, bevor ein Zweiter gefragt wird.
func (s stat) hedge() time.Duration {
	d := hedgeCold
	if s.n >= enough {
		d = min(max(s.p95, hedgeMin), hedgeMax)
	}
	return time.Duration(d * float64(time.Millisecond))
}

// limit: Frist für einen Versuch bei automatischem Timeout.
func (s stat) limit(back int) time.Duration {
	if s.n < enough {
		return askTimeout
	}
	d := max(4*s.p95, s.p95+4*s.jitter+50, tightMin) * float64(int(1)<<min(back, 8))
	return min(time.Duration(d*float64(time.Millisecond)), askTimeout)
}

// stats wertet geänderte Messwerte höchstens einmal je Sekunde neu aus; sortiert wird ohne Sperre.
func (p *peer) stats(now time.Time) stat {
	p.mu.Lock()
	if !p.dirty || !p.statAt.IsZero() && now.Sub(p.statAt) < time.Second {
		defer p.mu.Unlock()
		return p.stat
	}
	p.dirty, p.statAt = false, now
	s := stat{n: len(p.ring), ewma: p.ewma, jitter: p.jitter}
	v := append([]float64(nil), p.ring...)
	s.recent = p.recent()
	p.mu.Unlock()
	sort.Float64s(v)
	s.p50, s.spread = quantile(v, .5), quantile(v, .75)-quantile(v, .25)
	s.p95, s.p99 = quantile(v, .95), quantile(v, .99)
	p.mu.Lock()
	p.stat = s
	p.mu.Unlock()
	return s
}

// cand ist ein Resolver mit den Angaben, die für diese Anfrage gelten. Entsteht unter der Sperre von Resolvers.
type cand struct {
	p    *peer
	name string
	dhcp bool // fragt selbst mehrere Server nacheinander, braucht dafür die volle Frist
}

func candidates(l []*peer) []cand {
	r := make([]cand, len(l))
	for i, p := range l {
		r[i] = cand{p, p.u.Name, p.u.Addr == "dhcp"}
	}
	return r
}

const (
	unknown = iota
	byProbe
	byUser
)

// view ist der Stand eines Kandidaten zu Beginn einer Anfrage.
type view struct {
	cand
	s       stat
	kind    int
	val     float64 // Bewertung nach kind
	user    float64 // Bewertung aus echten Anfragen, -1 ohne
	probe   float64 // Bewertung aus einer frischen Probe, -1 ohne
	rest    bool
	doubt   bool // zuletzt gescheitert und seitdem keine gelungene Probe
	failed  bool
	fresh   bool // vor kurzem echte Antworten geliefert
	suspect bool
	alone   time.Duration // so lange darf ein Versuch allein laufen, bis der Nächste hilft; 0: bis zu seiner Frist
	tried   time.Time
}

func (c cand) view(now time.Time) view {
	p := c.p
	v := view{cand: c, s: p.stats(now), user: -1, probe: -1}
	p.mu.Lock()
	defer p.mu.Unlock()
	errs := p.errs
	if d := now.Sub(p.failAt); errs > 0 && d > 0 {
		errs *= math.Exp2(-float64(d) / float64(errHalf))
	}
	v.rest, v.failed, v.tried = now.Before(p.cool) || now.Before(p.outTill), p.fail > 0 || p.out, p.tried
	v.doubt = p.fail > 0 && !p.probeAt.After(p.failAt) || p.out
	v.fresh = v.s.n >= few && now.Sub(p.okAt) < probeValid
	v.suspect = p.lost-p.seen >= suspicious
	if v.s.n < enough || now.Sub(p.used) > idleAfter { // keine aktuellen Erfahrungswerte: es gilt die volle Frist
		v.alone = tightMin * time.Millisecond
	} else if p.back > 0 { // nach Fristablauf verlängert: die einfache muss reichen
		v.alone = v.s.limit(0)
	}
	if v.s.n > 0 {
		v.user = v.s.score(errs)
	}
	if !p.probeAt.IsZero() && now.Sub(p.probeAt) < probeValid {
		v.probe = (p.probe + 1) * (1 + 5*errs)
	}
	switch {
	case v.probe >= 0 && (v.s.n < few || now.Sub(p.okAt) > userValid):
		v.kind, v.val = byProbe, v.probe
	case v.user >= 0:
		v.kind, v.val = byUser, v.user
	}
	return v
}

// before ordnet Kandidaten: gemessene nach Bewertung, unbekannte danach in eingestellter Reihenfolge.
func (v *view) before(w *view) bool {
	if v.kind == unknown || w.kind == unknown {
		return v.kind != unknown && w.kind == unknown
	}
	return v.val < w.val
}

// gain vergleicht mit dem Favoriten: Anteil seiner Bewertung, 1 heißt kein Grund zum Wechseln.
// Proben werden nur mit Proben verglichen, denn der Testname liegt überall im Cache.
func (v *view) gain(fav *view, failover bool) float64 {
	if v.doubt && failover { // ohne Failover gibt es keine Proben, die ihn entlasten könnten
		return 1
	}
	a, b := v.user, fav.user
	if v.kind == byProbe {
		a, b = v.probe, fav.probe
	}
	if a < 0 || b < 0 {
		return 1
	}
	return a / b
}

// adaptive ist der gemeinsame Zustand des Modus im ganzen Dienst.
type adaptive struct {
	mu      sync.Mutex
	fav     *peer
	rival   *peer
	streak  int
	at      time.Time // letzte Auswertung
	credit  int
	pause   func() time.Duration                    // nur für Tests: Abstand der Proben
	watch   func(event string, q *dns.Msg, v *view) // nur für Tests
	gen     uint64                                  // steigt bei jeder Änderung von Netz oder Einstellungen
	next    time.Time
	running bool
	cancel  context.CancelFunc
	g       plusState
}

func (a *adaptive) earn() {
	a.mu.Lock()
	a.credit = min(a.credit+1, creditMax)
	a.mu.Unlock()
}
func (a *adaptive) spend() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.credit < creditCost {
		return false
	}
	a.credit -= creditCost
	return true
}

// halt bricht eine laufende Probe ab; ihr Ergebnis zählt nicht mehr.
func (a *adaptive) halt() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.gen++
	a.next = time.Time{}
	if a.cancel != nil {
		a.cancel()
	}
}

// rank: Favorit zuerst, dann die übrigen nach Bewertung, ruhende zuletzt.
func (a *adaptive) rank(l []cand, failover bool, now time.Time) []view {
	v := make([]view, len(l))
	for i, c := range l {
		v[i] = c.view(now)
	}
	return a.choose(v, failover, now)
}
func (a *adaptive) choose(v []view, failover bool, now time.Time) []view {
	sort.SliceStable(v, func(i, k int) bool {
		if v[i].rest != v[k].rest {
			return v[k].rest
		}
		return v[i].before(&v[k])
	})
	if len(v) < 2 {
		return v
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	f := -1
	for i := range v {
		if v[i].p == a.fav && (!v[i].rest || v[0].rest) {
			f = i
		}
	}
	switch {
	case f < 0: // neu oder ausgefallen: sofort der beste
		f = 0
		a.fav, a.rival, a.streak, a.at = v[0].p, nil, 0, now
	case now.Sub(a.at) >= time.Second:
		a.at = now
		best, b := .85, -1
		for i := range v {
			if i != f && !v[i].rest {
				if g := v[i].gain(&v[f], failover); g <= best {
					best, b = g, i
				}
			}
		}
		switch {
		case b < 0:
			a.rival, a.streak = nil, 0
		case v[b].p != a.rival:
			a.rival, a.streak = v[b].p, 1
		default:
			a.streak++
		}
		if a.streak >= 2 {
			f = b
			a.fav, a.rival, a.streak = v[b].p, nil, 0
		}
	}
	x := v[f]
	copy(v[1:f+1], v[:f])
	v[0] = x
	return v
}

type tightKey struct{}

// exchange kehrt bei Abbruch und Fristende sofort zurück, auch wenn der Transport den Kontext nicht beachtet (DoT).
func exchange(ctx context.Context, x upstream.Upstream, q *dns.Msg) (*dns.Msg, error) {
	type res struct {
		m   *dns.Msg
		err error
	}
	ch := make(chan res, 1)
	go func() {
		m, err := x.Exchange(ctx, q)
		ch <- res{m, err}
	}()
	select {
	case r := <-ch:
		return r.m, r.err
	case <-ctx.Done():
		select {
		case r := <-ch:
			return r.m, r.err
		default:
			return nil, ctx.Err()
		}
	}
}
func timedOut(err error) bool {
	var n net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &n) && n.Timeout()
}

// attempt ist ein Versuch mit eigener Frist und genau einer Messung; der letzte mögliche hat die volle, damit eine späte Antwort noch zählt.
// Abbruch und Ende des Auftrags zählen nicht.
func (v *view) attempt(ctx context.Context, c *Config, q *dns.Msg, last bool) (*answer, error) {
	p, t := v.p, time.Now()
	p.mu.Lock()
	idle, back := t.Sub(p.used) > idleAfter, p.back
	p.used = t
	p.mu.Unlock()
	d := c.wait()
	if c.Timeout == 0 && !idle && !v.dhcp && !last {
		d = v.s.limit(back)
	}
	end, has := ctx.Deadline()
	own := !has || t.Add(d).Before(end)
	x, stop := context.WithTimeout(context.WithValue(ctx, tightKey{}, true), d)
	defer stop()
	m, err := exchange(x, p.x, q.Copy())
	now := time.Now()
	ms := float64(now.Sub(t).Microseconds()) / 1000
	if err == nil && !matches(q, m) {
		err = errWrong
	}
	if err != nil && (ctx.Err() != nil || !own && timedOut(err)) {
		return nil, err
	}
	p.note(ms, err, now)
	return &answer{m: m, up: v.name, ms: ms}, err
}

// hedge fragt den besten und, wenn er zögert und das Budget reicht, genau einen zweiten. Scheitern beide, folgen die übrigen einzeln.
// Kein Auftrag soll die volle Frist auf einen verstummten Resolver warten, solange es Ersatz gibt. Deshalb darf der nächste auch ohne
// Gutschrift ran, wenn der Erste gerade ein Rennen verloren hat oder wenn ein Versuch zu lange allein läuft (view.alone).
// Zurück kommt eine endgültige Antwort oder die erste schwache samt letztem Fehler.
func (r *Resolvers) hedge(parent context.Context, c *Config, l []cand, q *dns.Msg) (done, weak *answer, err error) {
	r.ad.earn()
	v := r.ad.rank(l, c.Failover, time.Now())
	if !c.Failover {
		v = v[:1]
	}
	ctx, stop := context.WithCancel(parent)
	defer stop()
	type res struct {
		i   int
		a   *answer
		err error
	}
	ch := make(chan res, len(v)) // Platz für alle, damit niemand hängen bleibt
	next, open := 0, 0
	began := make([]time.Time, len(v)) // Beginn je Versuch, null nach der Rückmeldung
	start := func() {
		i := next
		next++
		open++
		began[i] = time.Now()
		go func() {
			a, err := v[i].attempt(ctx, c, q, i == len(v)-1)
			ch <- res{i, a, err}
		}()
	}
	look := func(event string) {
		if r.ad.watch != nil {
			r.ad.watch(event, q, &v[0])
		}
	}
	t := time.NewTimer(time.Hour)
	defer t.Stop()
	var fire <-chan time.Time // t gilt
	var lost <-chan struct{}  // der Erste verliert in einem anderen Auftrag
	hedged, alone := false, false
	second := func(why string) {
		fire, lost, alone, hedged = nil, nil, false, true
		v[0].p.count(false)
		look(why)
		start()
	}
	// stall stellt den Timer, falls ein Versuch allein läuft und seine Frist zu lang zum Warten ist.
	stall := func() {
		for i := range next {
			if open == 1 && next < len(v) && !began[i].IsZero() && v[i].alone > 0 {
				t.Reset(time.Until(began[i].Add(v[i].alone)))
				fire, alone = t.C, true
			}
		}
	}
	look("start")
	start()
	if len(v) > 1 && !v[1].rest {
		t.Reset(v[0].s.hedge())
		fire = t.C
	} else {
		stall()
	}
	for {
		var x res
		select {
		case x = <-ch:
		case <-parent.Done():
			return nil, weak, parent.Err()
		case <-fire:
			fire = nil
			select {
			case x = <-ch: // gerade noch rechtzeitig
			default:
				if parent.Err() != nil {
					continue
				}
				switch {
				case alone && next > 1:
					alone = false
					start()
				case alone:
					second("hedge late")
				case r.ad.spend():
					second("hedge credit")
				default:
					if lost = v[0].p.beaten(); lost == nil {
						second("hedge lost")
						continue
					}
					look("denied")
					stall()
				}
				continue
			}
		case <-lost: // ein anderer Auftrag hat gezeigt, dass der Erste hängt
			lost = nil
			select {
			case x = <-ch:
			default:
				if parent.Err() == nil {
					second("hedge lost")
				}
				continue
			}
		}
		open--
		began[x.i] = time.Time{}
		fire, lost, alone = nil, nil, false // nach der ersten Rückmeldung geht es ohne Zweitanfrage weiter
		if x.err != nil {
			err = x.err
		} else if final(x.a.m) {
			if hedged && x.i == 1 && open > 0 {
				v[0].p.count(true)
			}
			return x.a, weak, nil
		} else if weak == nil {
			weak = x.a
		}
		if parent.Err() != nil {
			return nil, weak, parent.Err()
		}
		if open == 0 {
			if next == len(v) {
				return nil, weak, err
			}
			start()
		}
		stall()
	}
}

// count: Der Erste stand beim Start des Zweiten noch aus oder hat dann verloren. Seine Laufzeit bleibt unbekannt.
func (p *peer) count(lost bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if lost {
		p.lost++
		p.behind++
		p.lostAt = time.Now()
		if p.wake != nil {
			close(p.wake)
			p.wake = nil
		}
		if p.behind >= suspicious {
			p.out, p.outTill = true, p.lostAt.Add(10*time.Second)
		}
	} else {
		p.hung++
	}
}

// beaten: nil, wenn er seit einer Niederlage nicht mehr geantwortet hat; sonst ein Kanal, der die nächste Niederlage meldet.
func (p *peer) beaten() <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.behind > 0 {
		return nil
	}
	if p.wake == nil {
		p.wake = make(chan struct{})
	}
	return p.wake
}

// tick hängt am Zeitgeber des Dienstes und startet etwa einmal je Minute höchstens eine Probe.
func (r *Resolvers) tick(ctx context.Context, now time.Time, ready func() bool) {
	r.mu.RLock()
	c, l := r.c, candidates(r.eligible())
	r.mu.RUnlock()
	if c.Strategy != "adaptive" && c.Strategy != plus || !c.Custom || !c.Failover || len(l) < 2 {
		return
	}
	if !ready() {
		r.ad.halt()
		return
	}
	if c.Strategy == plus {
		r.tickPlus(ctx, c, l, now)
		return
	}
	a := &r.ad
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.running || now.Before(a.next) {
		return
	}
	first := a.next.IsZero()
	a.next = now.Add(50*time.Second + rand.N(20*time.Second))
	if a.pause != nil {
		a.next = now.Add(a.pause())
	}
	if first {
		return
	}
	p := due(l, a.fav, now)
	if p == nil {
		return
	}
	a.probe(ctx, c, p, now, nil)
}

// probe misst einen Resolver im Hintergrund. Aufrufer hält a.mu; after läuft mit beiden Sperren.
func (a *adaptive) probe(ctx context.Context, c *Config, p *peer, now time.Time, after func(ok bool, ms float64, end time.Time)) {
	p.mu.Lock()
	if p.health.checking {
		p.mu.Unlock()
		return
	}
	p.health.checking, p.health.done = true, make(chan struct{})
	p.tried, p.seen = now, p.lost
	p.mu.Unlock()
	gen := a.gen
	x, stop := context.WithTimeout(ctx, c.wait())
	a.running, a.cancel = true, stop
	go func() {
		q := question("example.com.", dns.TypeA)
		t := time.Now()
		m, err := exchange(x, p.x, q)
		end := time.Now()
		ok := err == nil && matches(q, m) && m.Rcode == dns.RcodeSuccess
		a.mu.Lock()
		defer a.mu.Unlock()
		defer func() { p.mu.Lock(); p.health.checking = false; close(p.health.done); p.mu.Unlock() }()
		stop()
		a.running, a.cancel = false, nil
		if a.gen != gen || ctx.Err() != nil {
			return
		}
		if ok {
			p.observe(t, float64(end.Sub(t).Microseconds())/1000, m, nil, "adaptive")
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.probeAt = (time.Time{}); ok { // eine gescheiterte Probe sperrt niemanden, empfiehlt aber auch nicht
			p.probe, p.probeAt = float64(end.Sub(t).Microseconds())/1000, end
			p.out, p.behind = false, 0
		}
		if after != nil {
			after(ok, float64(end.Sub(t).Microseconds())/1000, end)
		}
	}()
}

// due wählt, wen die nächste Probe trifft: am längsten nicht geprüft, Alternativen vor dem Favoriten.
func due(l []cand, fav *peer, now time.Time) *peer {
	v := make([]view, len(l))
	f, probed := 0, false
	for i, c := range l {
		v[i] = c.view(now)
		if c.p == fav {
			f = i
		}
	}
	for i := range v {
		probed = probed || i != f && v[i].kind == byProbe
	}
	best := -1
	for i := range v {
		old := now.Sub(v[i].tried) >= probeAgain
		var need bool
		switch {
		case v[i].suspect:
			need = true
		case i == f: // nur als Maßstab für Alternativen, die allein Proben haben
			need = probed && old
		default:
			need = v[i].failed || old && !v[i].fresh
		}
		if need && (best < 0 || v[i].tried.Before(v[best].tried) || v[i].tried.Equal(v[best].tried) && best == f) {
			best = i
		}
	}
	if best < 0 {
		return nil
	}
	return v[best].p
}

// recent: Median der letzten 20 Antworten. Aufrufer hält p.mu.
func (p *peer) recent() float64 {
	n := min(len(p.ring), enough)
	v := make([]float64, n)
	for i := range v {
		v[i] = p.ring[(p.pos+len(p.ring)-1-i)%len(p.ring)]
	}
	return median(v)
}
