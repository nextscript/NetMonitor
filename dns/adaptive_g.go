package main

import (
	"context"
	"math"
	"math/rand/v2"
	"sort"
	"time"

	"github.com/miekg/dns"
)

// Strategie „Adaptiv Plus“ (adaptive-plus, Variante G). Messwerte, Rangfolge und Transport teilt sie mit adaptive.go.
// Neu sind: Wartezeit nach Zustand der Leitung, Proben nach Anfragemenge, Sicherung je Resolver mit Erholung,
// zeitweise Auto-Auswahl bei unruhiger Leitung und eine begrenzt verlängerbare Frist.

// Tuning: alle Stellschrauben an einer Stelle; 0 heißt Standard, siehe tunings.
type Tuning struct {
	HedgeMin     int `json:"hedgeMin"`     // ms, früheste Zweitanfrage
	HedgeMax     int `json:"hedgeMax"`     // ms, späteste
	HedgeCold    int `json:"hedgeCold"`    // ms, ohne genug Messwerte
	HedgeJitter  int `json:"hedgeJitter"`  // %, so viel vom Jitter kommt auf P95 dazu
	Budget       int `json:"budget"`       // %, höchstens so viele Zweitanfragen auf Verdacht
	Parallel     int `json:"parallel"`     // Versuche je Auftrag gleichzeitig
	Stagger      int `json:"stagger"`      // ms, bis der nächste hilft, wenn Messwerte fehlen
	Losses       int `json:"losses"`       // verlorene Rennen in Folge, die die Sicherung auslösen
	Fails        int `json:"fails"`        // Fehler in Folge, die sie auslösen
	OpenMin      int `json:"openMin"`      // s, erste Pause eines ausgefallenen Resolvers
	OpenMax      int `json:"openMax"`      // s, längste
	ProbeShare   int `json:"probeShare"`   // %, Proben je Anfrage
	ProbeTrouble int `json:"probeTrouble"` // %, bei Störung oder nach Netzwechsel
	ProbeEvery   int `json:"probeEvery"`   // s, Mindestabstand
	ProbeFast    int `json:"probeFast"`    // s, bei Störung
	Swing        int `json:"swing"`        // %, so weit weichen die letzten Antwortzeiten vom Üblichen ab
	Loss         int `json:"loss"`         // %, Verlustquote; ab hier gilt die Leitung als unruhig. Über P95 liegen auch gesund 5 %
	Enter        int `json:"enter"`        // so viele unruhige Auswertungen in Folge bis zur Auto-Auswahl
	Hold         int `json:"hold"`         // s, so lange bleibt sie mindestens
	Calm         int `json:"calm"`         // s ohne Unruhe bis zur Rückkehr
	Cooldown     int `json:"cooldown"`     // s nach der Rückkehr ohne neuen Wechsel
	Deadline     int `json:"deadline"`     // ms, Frist des letzten möglichen Versuchs
	DeadlineMax  int `json:"deadlineMax"`  // ms, äußerste Grenze für den ganzen Auftrag
	Extends      int `json:"extends"`      // so oft darf ein Versuch verlängert werden
	Retries      int `json:"retries"`      // so oft wird noch einmal gefragt, wenn alle versagt haben
}

type tuning struct {
	name          string
	at            func(*Tuning) *int
	def, min, max int
}

var tunings = []tuning{
	{"hedgeMin", func(t *Tuning) *int { return &t.HedgeMin }, 10, 1, 1000},
	{"hedgeMax", func(t *Tuning) *int { return &t.HedgeMax }, 300, 10, 2000},
	{"hedgeCold", func(t *Tuning) *int { return &t.HedgeCold }, 50, 10, 2000},
	{"hedgeJitter", func(t *Tuning) *int { return &t.HedgeJitter }, 100, 1, 1000},
	{"budget", func(t *Tuning) *int { return &t.Budget }, 9, 1, 100},
	{"parallel", func(t *Tuning) *int { return &t.Parallel }, 3, 1, 3},
	{"stagger", func(t *Tuning) *int { return &t.Stagger }, 300, 50, 2000},
	{"losses", func(t *Tuning) *int { return &t.Losses }, 3, 1, 20},
	{"fails", func(t *Tuning) *int { return &t.Fails }, 2, 1, 20},
	{"openMin", func(t *Tuning) *int { return &t.OpenMin }, 5, 1, 600},
	{"openMax", func(t *Tuning) *int { return &t.OpenMax }, 60, 1, 3600},
	{"probeShare", func(t *Tuning) *int { return &t.ProbeShare }, 2, 1, 100},
	{"probeTrouble", func(t *Tuning) *int { return &t.ProbeTrouble }, 5, 1, 100},
	{"probeEvery", func(t *Tuning) *int { return &t.ProbeEvery }, 30, 5, 3600},
	{"probeFast", func(t *Tuning) *int { return &t.ProbeFast }, 5, 5, 3600},
	{"swing", func(t *Tuning) *int { return &t.Swing }, 30, 5, 1000},
	{"loss", func(t *Tuning) *int { return &t.Loss }, 15, 1, 100},
	{"enter", func(t *Tuning) *int { return &t.Enter }, 5, 1, 100},
	{"hold", func(t *Tuning) *int { return &t.Hold }, 60, 1, 3600},
	{"calm", func(t *Tuning) *int { return &t.Calm }, 60, 1, 3600},
	{"cooldown", func(t *Tuning) *int { return &t.Cooldown }, 120, 1, 3600},
	{"deadline", func(t *Tuning) *int { return &t.Deadline }, 2500, 500, 5000},
	{"deadlineMax", func(t *Tuning) *int { return &t.DeadlineMax }, 4000, 500, 6000},
	{"extends", func(t *Tuning) *int { return &t.Extends }, 3, 1, 10},
	{"retries", func(t *Tuning) *int { return &t.Retries }, 6, 1, 10},
}

// check bringt eigene Werte in die erlaubten Grenzen; 0 bleibt 0.
func (t *Tuning) check() {
	for _, x := range tunings {
		if p := x.at(t); *p != 0 {
			*p = min(max(*p, x.min), x.max)
		}
	}
}

// full setzt die Standardwerte ein.
func (t Tuning) full() Tuning {
	for _, x := range tunings {
		if p := x.at(&t); *p == 0 {
			*p = x.def
		}
	}
	t.HedgeMax, t.OpenMax, t.DeadlineMax = max(t.HedgeMax, t.HedgeMin), max(t.OpenMax, t.OpenMin), max(t.DeadlineMax, t.Deadline)
	t.HedgeCold = min(max(t.HedgeCold, t.HedgeMin), t.HedgeMax)
	return t
}

const plus = "adaptive-plus"

func millis(n int) time.Duration  { return time.Duration(n) * time.Millisecond }
func seconds(n int) time.Duration { return time.Duration(n) * time.Second }

// plusState ist der Zustand der Strategie im ganzen Dienst, geschützt von adaptive.mu.
type plusState struct {
	from    *Config // zu diesen Einstellungen gehört t
	t       Tuning
	gen     uint64
	credit  float64 // Zweitanfragen auf Verdacht
	probes  float64 // Guthaben für Proben: wächst mit jeder Anfrage, im Leerlauf also nicht
	asked   time.Time
	changed time.Time // letzter Wechsel von Netz oder Einstellungen
	next    time.Time // nächste Probe frühestens
	looked  time.Time
	uneasy  int  // unruhige Auswertungen in Folge
	auto    bool // vorübergehend Auto-Auswahl; die Einstellung des Nutzers bleibt unberührt
	since   time.Time
	calm    time.Time // seither ruhig
	flips   int
	rnd     func() float64 // nur für Tests
}

func (g *plusState) random() float64 {
	if g.rnd != nil {
		return g.rnd()
	}
	return rand.Float64()
}

// breaker nimmt einen ausgefallenen Resolver aus dem Rennen. Offen: nur noch letzter Ausweg. Nach der Pause halb offen:
// eine gelungene Probe oder Antwort schließt sie, ein Fehlschlag verdoppelt die Pause. Geschützt von peer.mu.
type breaker struct {
	open  bool
	at    time.Time // letzte Auslösung
	till  time.Time
	well  time.Time // seither geschlossen
	times int       // Auslösungen, die noch nachwirken
}

func (b *breaker) shut(now time.Time) {
	if b.open {
		b.open, b.well = false, now
	}
}
func (b *breaker) trip(now time.Time, t *Tuning, rnd float64) {
	if b.open && now.Before(b.till) {
		return // Nachzügler
	}
	if !b.open { // je länger gesund, desto mehr ist vergessen
		b.times = max(b.times-int(min(now.Sub(b.well)/seconds(2*t.OpenMin), 100)), 0)
	}
	d := min(float64(t.OpenMin)*math.Exp2(float64(min(b.times, 12))), float64(t.OpenMax)) * (.8 + .4*rnd)
	b.open, b.at, b.till = true, now, now.Add(time.Duration(d*float64(time.Second)))
	b.times++
}

// sync übernimmt geänderte Einstellungen und Netzwechsel. Aufrufer hält a.mu.
func (a *adaptive) sync(c *Config, now time.Time) *Tuning {
	g := &a.g
	if g.from != c {
		g.from, g.t = c, c.Adaptive.full()
	}
	if g.gen != a.gen || g.changed.IsZero() {
		g.gen, g.changed, g.next = a.gen, now, time.Time{}
		g.auto, g.uneasy, g.credit, g.probes = false, 0, 1, 1
	}
	return &g.t
}

// racer ist ein Kandidat mit dem, was diese Strategie zusätzlich wissen muss.
type racer struct {
	view
	half     bool    // Sicherung halb offen
	loss     float64 // geglättete Verlustquote 0..1
	last     float64 // letzte Antwortzeit, ms
	idle     bool    // Verbindung vermutlich abgebaut
	behind   bool    // hat zuletzt ein Rennen verloren
	answered bool    // hat in den letzten Minuten geantwortet
}

func (c cand) racer(now time.Time) racer {
	x := racer{view: c.view(now)}
	p := c.p
	p.mu.Lock()
	defer p.mu.Unlock()
	x.rest, x.half = p.brk.open, p.brk.open && !now.Before(p.brk.till)
	x.loss, x.last, x.behind = p.loss, p.prev, p.behind > 0
	x.idle = now.Sub(p.used) > idleAfter
	x.answered = len(p.ring) > 0 && now.Sub(p.okAt) < probeValid
	if age := now.Sub(p.okAt); x.kind == byUser && x.s.n >= enough && age > time.Second {
		// Wer nicht mehr gefragt wird, behielte sonst den Stand seiner schlechtesten Minute: Kurzzeitwerte verblassen zum Üblichen hin.
		s, f := x.s, math.Exp2(-age.Seconds()/15)
		s.ewma = s.p50 + (s.ewma-s.p50)*f
		s.jitter = min(s.jitter, s.spread+(s.jitter-s.spread)*f)
		x.user *= s.score(0) / x.s.score(0)
		x.val = x.user
	}
	return x
}

// delay: So lange hat der Erste Zeit. Auf ruhiger Leitung etwas mehr als P95, damit kaum eine Frage doppelt hinausgeht;
// je schlechter er gerade ist, desto näher an seiner üblichen Antwortzeit.
func (x *racer) delay(t *Tuning) time.Duration {
	s := x.s
	d := float64(t.HedgeCold)
	if s.n >= enough {
		j := max(s.jitter*float64(t.HedgeJitter)/100, 1) // sonst träfe die Zweitanfrage bei gleichmäßigen Antwortzeiten genau mit der Antwort zusammen
		d = min(s.p95, 3*s.p50) + j
		bad := (2*s.ewma+x.last)/3/max(s.p50, 1) - 1.3
		if x.loss > float64(t.Loss)/100 {
			bad = max(bad, 4*x.loss)
		}
		if x.behind {
			bad = 1
		}
		d += (min(d, s.p50+j) - d) * min(max(bad, 0), 1)
		if x.idle { // ein neuer Verbindungsaufbau braucht mehrere Umläufe und ist kein Ausfall
			d = max(d, 3*s.p50, float64(t.HedgeCold))
		}
	}
	return time.Duration(min(max(d, float64(t.HedgeMin)), float64(t.HedgeMax)) * float64(time.Millisecond))
}

// soft: Danach gilt ein Versuch als überfällig und der Nächste hilft. Abgebrochen wird er deshalb noch nicht.
func (x *racer) soft(t *Tuning) time.Duration {
	if x.s.n < enough || x.idle || x.dhcp {
		return millis(t.Stagger)
	}
	return max(x.s.limit(0), millis(t.Stagger))
}

// more: Verlängerung nach den bisherigen Antwortzeiten.
func (x *racer) more() time.Duration {
	return time.Duration(min(max(x.s.p95+4*x.s.jitter, 100), 1000) * float64(time.Millisecond))
}

// line ordnet die Kandidaten: gesunde nach Bewertung, dann halb offene, zuletzt ausgefallene. Sind alle ausgefallen, kommen trotzdem alle dran.
func (r *Resolvers) line(c *Config, l []cand, now time.Time) ([]racer, Tuning) {
	x := make([]racer, len(l))
	v := make([]view, len(l))
	for i, k := range l {
		x[i] = k.racer(now)
		v[i] = x[i].view
	}
	a := &r.ad
	a.mu.Lock()
	t := *a.sync(c, now)
	g := &a.g
	share := t.ProbeShare
	if g.auto || now.Sub(g.changed) < time.Minute {
		share = t.ProbeTrouble
	}
	for i := range x {
		if x[i].rest {
			share = t.ProbeTrouble
		}
	}
	g.asked = now
	g.credit = min(g.credit+float64(t.Budget)/100, 5)
	g.probes = min(g.probes+float64(share)/100, 3)
	a.mu.Unlock()
	v = a.choose(v, c.Failover, now)
	rank := map[*peer]int{}
	for i := range v {
		rank[v[i].p] = i
	}
	if len(l) > 1 {
		for i := range x {
			if x[i].p == v[0].p {
				a.watchLine(&x[i], now)
			}
		}
	}
	a.mu.Lock()
	auto := g.auto
	a.mu.Unlock()
	if auto && c.Failover {
		p := make([]*peer, len(l))
		for i := range v {
			p[i] = v[i].p
		}
		for i, y := range r.order(autoOnly, p, now) {
			rank[y] = i
		}
	}
	sort.SliceStable(x, func(i, k int) bool {
		if x[i].rest != x[k].rest {
			return x[k].rest
		}
		if x[i].half != x[k].half {
			return x[i].half
		}
		return rank[x[i].p] < rank[x[k].p]
	})
	return x, t
}

var autoOnly = &Config{Strategy: "auto"}

// watchLine beurteilt höchstens einmal je Sekunde, ob der Favorit unruhig ist, und schaltet mit Haltezeit, Beruhigung und Sperre um.
// Ein einzelner Ausfall zählt nicht: Den erledigt die Sicherung, danach ist ein anderer Favorit.
func (a *adaptive) watchLine(x *racer, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	g := &a.g
	if now.Sub(g.looked) < time.Second {
		return
	}
	g.looked = now
	swing := 0.
	if x.s.n >= 3*enough && x.s.p50 > 0 {
		r := x.s.recent / x.s.p50
		swing = 100 * (max(r, 1/r) - 1)
		// nur was über die normale Streuung hinausgeht: das Vierfache dessen, was der Median von 20 Werten von selbst schwankt
		if noise := .2 * x.s.spread; math.Abs(x.s.recent-x.s.p50) < 4*noise {
			swing = 0
		}
	}
	loss := 100 * x.loss
	t := &g.t
	if g.auto {
		if swing > float64(t.Swing)/2 || loss > float64(t.Loss)/2 {
			g.calm = now
		}
		if now.Sub(g.since) >= seconds(t.Hold) && now.Sub(g.calm) >= seconds(t.Calm) {
			g.auto, g.since, g.uneasy = false, now, 0
			g.flips++
		}
		return
	}
	if swing < float64(t.Swing) && loss < float64(t.Loss) {
		g.uneasy = 0
		return
	}
	if g.uneasy++; g.uneasy >= t.Enter && (g.flips == 0 || now.Sub(g.since) >= seconds(t.Cooldown)) {
		g.auto, g.since, g.calm = true, now, now
		g.flips++
	}
}

func (a *adaptive) afford() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.g.credit < 1-1e-9 {
		return false
	}
	a.g.credit--
	return true
}

// swinging: wählt gerade vorübergehend die Automatik?
func (r *Resolvers) swinging() bool {
	r.mu.RLock()
	on := r.c.Strategy == plus
	r.mu.RUnlock()
	r.ad.mu.Lock()
	defer r.ad.mu.Unlock()
	return on && r.ad.g.auto && r.ad.g.gen == r.ad.gen
}

// judge bucht das Ergebnis eines Versuchs: Fehler und Fristende zählen, ein Abbruch durch uns nicht.
func (p *peer) judge(ms float64, err error, now time.Time, t *Tuning, rnd float64) {
	p.note(ms, err, now)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.loss *= .95; err == nil {
		p.brk.shut(now)
		return
	}
	p.loss += .05
	if p.fail >= t.Fails || p.brk.open || len(p.ring) == 0 {
		p.brk.trip(now, t, rnd)
	}
}

// beat: Ein später gefragter war schneller. Die bisherige Dauer ist eine Untergrenze und fließt so in die Bewertung ein.
func (p *peer) beat(ms float64, now time.Time, t *Tuning, rnd float64) {
	p.count(true)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.loss = .95*p.loss + .05
	if len(p.ring) > 0 && ms > p.ewma {
		p.ewma += (ms - p.ewma) * .2
	}
	if p.behind >= t.Losses || p.brk.open {
		p.brk.trip(now, t, rnd)
	}
}

// steer führt einen Auftrag: bester zuerst, bei Zögern ein zweiter, bei klarem Fehler oder Überfälligkeit sofort der nächste.
// Langsame Versuche laufen weiter, solange Platz ist; so geht keine späte, aber gute Antwort verloren.
func (r *Resolvers) steer(parent context.Context, c *Config, l []cand, q *dns.Msg) (done, weak *answer, err error) {
	v, t := r.line(c, l, time.Now())
	if !c.Failover {
		v = v[:1]
	}
	manual := c.Timeout > 0
	frist, last := millis(t.Deadline), millis(t.DeadlineMax)
	if manual { // vom Nutzer festgelegt: weder kürzer noch länger
		frist, last = c.wait(), time.Duration(len(v))*c.wait()
	}
	ctx, stop := context.WithTimeout(context.WithValue(parent, tightKey{}, true), last)
	defer stop()
	type res struct {
		i   int
		m   *dns.Msg
		err error
		at  time.Time
	}
	type try struct {
		began, soft time.Time
		stop        context.CancelFunc
		open, late  bool
		more        int
	}
	ch := make(chan res, len(v)+t.Retries)
	run := make([]try, len(v)+t.Retries)
	n, again := len(v), 0 // Resolver und Wiederholungen
	var retry time.Time
	next, open := 0, 0
	look := func(event string) {
		if r.ad.watch != nil {
			r.ad.watch(event, q, &v[0].view)
		}
	}
	rnd := func() float64 { r.ad.mu.Lock(); defer r.ad.mu.Unlock(); return r.ad.g.random() }
	start := func(event string) {
		i := next
		next++
		open++
		now := time.Now()
		x, end := context.WithCancel(ctx)
		run[i] = try{began: now, soft: now.Add(min(v[i].soft(&t), frist)), stop: end, open: true}
		p := v[i].p
		p.mu.Lock()
		p.used = now
		p.mu.Unlock()
		look(event)
		go func() {
			m, err := exchange(x, p.x, q.Copy())
			ch <- res{i, m, err, time.Now()}
		}()
	}
	took := func(i int, now time.Time) float64 { return float64(now.Sub(run[i].began).Microseconds()) / 1000 }
	cut := func(i int, now time.Time) { // Frist abgelaufen
		run[i].open = false
		run[i].stop()
		open--
		err = context.DeadlineExceeded
		v[i].p.judge(took(i, now), err, now, &t, rnd())
	}
	defer func() {
		for i := range next {
			run[i].stop()
		}
	}()
	// help: Der nächste kommt dazu, notfalls anstelle des ältesten überfälligen.
	help := func(event string, now time.Time) {
		if open >= t.Parallel {
			for i := range next {
				if run[i].open && run[i].late {
					cut(i, now)
					break
				}
			}
		}
		if open < t.Parallel {
			start(event)
		}
	}
	// once: alle sind gefragt und keiner hat geliefert. Dann kommt der beste mit wachsendem Abstand noch einmal dran, ein verlorenes Paket oder ein
	// kurzer Netzwechsel soll keinen Fehler ergeben. Lehnen die Resolver ausdrücklich ab, bleibt es dabei.
	once := func(now time.Time, wait bool) bool {
		if again >= t.Retries || weak != nil || manual || !retry.IsZero() {
			return !retry.IsZero()
		}
		d := time.Duration(0)
		if wait {
			d = 100 * time.Millisecond << again
		}
		if at := now.Add(d); at.Before(run[0].began.Add(frist)) {
			retry = at
		}
		return !retry.IsZero()
	}
	start("start")
	var hedge time.Time
	var lost <-chan struct{}
	if len(v) > 1 && (!v[1].rest || v[1].half) && t.Parallel > 1 {
		hedge = run[0].began.Add(v[0].delay(&t))
	}
	second := func(event string) {
		hedge, lost, run[0].late = time.Time{}, nil, true
		v[0].p.count(false)
		start(event)
		if n > 2 && t.Parallel > 2 && !v[2].rest { // schweigt auch der, folgt der dritte nach dessen Wartezeit
			hedge = run[1].began.Add(v[1].delay(&t))
		}
	}
	clock := time.NewTimer(time.Hour)
	defer clock.Stop()
	for {
		at := hedge
		if !retry.IsZero() && (at.IsZero() || retry.Before(at)) {
			at = retry
		}
		for i := range next {
			if run[i].open && (at.IsZero() || run[i].soft.Before(at)) {
				at = run[i].soft
			}
		}
		clock.Reset(time.Until(at))
		var x res
		got := false
		select {
		case x = <-ch:
			got = true
		case <-parent.Done():
			return nil, weak, parent.Err()
		case <-clock.C:
		case <-lost:
		}
		if !got { // gerade noch rechtzeitig?
			select {
			case x = <-ch:
				got = true
			default:
			}
		}
		if parent.Err() != nil && !got {
			return nil, weak, parent.Err()
		}
		now := time.Now()
		if !got {
			if lost != nil {
				select {
				case <-lost: // ein anderer Auftrag hat gezeigt, dass der Erste hängt
					second("hedge lost")
					continue
				default:
				}
			}
			if !hedge.IsZero() && !now.Before(hedge) {
				hedge = time.Time{}
				if next > 1 {
					if next > 2 {
						continue
					}
					if v[1].p.beaten() == nil || r.ad.afford() {
						run[1].late = true
						start("third")
					}
					continue
				}
				if r.ad.afford() {
					second("hedge credit")
				} else if lost = v[0].p.beaten(); lost == nil {
					second("hedge lost")
				} else {
					look("denied")
				}
				continue
			}
			if !retry.IsZero() && !now.Before(retry) {
				retry = time.Time{}
				pick := again % n
				for i := range n {
					if v[(again+i)%n].answered && !v[(again+i)%n].rest {
						pick = (again + i) % n
						break
					}
				}
				again++
				v = append(v, v[pick])
				help("again", now)
				continue
			}
			for i := range next {
				k := &run[i]
				if !k.open || now.Before(k.soft) {
					continue
				}
				k.late = true
				end := k.began.Add(frist)
				switch {
				case next < len(v):
					k.soft, hedge = end, time.Time{}
					event := "third"
					if next == 1 {
						lost = nil
						v[0].p.count(false)
						event = "hedge late"
					}
					help(event, now)
				case now.Before(end):
					k.soft = end
					all := true
					for n := range next {
						all = all && (!run[n].open || run[n].late)
					}
					if all { // sonst verdrängt die Wiederholung einen, der nur langsam ist
						once(now, false)
					}
				default:
					// Mehrere sind zugleich langsam: wer zuletzt noch geantwortet hat, bekommt etwas mehr Zeit.
					slow := 0
					for n := range next {
						if run[n].late {
							slow++
						}
					}
					limit := run[0].began.Add(last)
					if !manual && slow > 1 && v[i].answered && k.more < t.Extends && now.Before(limit) {
						k.more++
						if k.soft = now.Add(v[i].more()); k.soft.After(limit) {
							k.soft = limit
						}
						look("extend")
					} else {
						cut(i, now)
					}
				}
			}
			if open == 0 && next < len(v) {
				start("third")
			} else if open == 0 && !once(now, true) {
				return nil, weak, err
			}
			continue
		}
		if !run[x.i].open {
			continue // schon abgeschrieben
		}
		run[x.i].open = false
		open--
		if parent.Err() != nil && x.err != nil {
			return nil, weak, parent.Err()
		}
		if x.err == nil && !matches(q, x.m) {
			x.err = errWrong
		}
		ms := float64(x.at.Sub(run[x.i].began).Microseconds()) / 1000
		bad := x.err
		if bad == nil && !final(x.m) && x.m.Rcode != dns.RcodeServerFailure {
			bad = errRefused // lehnt uns ab; NXDOMAIN und gesperrte Namen sind dagegen gültige Antworten
		}
		v[x.i].p.judge(ms, bad, x.at, &t, rnd())
		if x.err != nil {
			err = x.err
		} else if a := (&answer{m: x.m, up: v[x.i].name, ms: ms}); final(x.m) {
			for i := range x.i {
				if run[i].open {
					v[i].p.beat(took(i, x.at), x.at, &t, rnd())
				}
			}
			return a, weak, nil
		} else if weak == nil {
			weak = a
		}
		hedge, lost = time.Time{}, nil
		if next < len(v) { // klarer Fehler: nicht warten, außer ein anderer ist noch gut in der Zeit
			fine := false
			for i := range next {
				fine = fine || run[i].open && !run[i].late
			}
			if !fine {
				help("third", now)
			}
		} else if open == 0 && !once(now, true) {
			return nil, weak, err
		}
	}
}

// tickPlus startet höchstens eine Probe. Guthaben gibt es nur für echte Anfragen, deshalb ist im Leerlauf Ruhe.
func (r *Resolvers) tickPlus(ctx context.Context, c *Config, l []cand, now time.Time) {
	a := &r.ad
	a.mu.Lock()
	defer a.mu.Unlock()
	t := a.sync(c, now)
	g := &a.g
	if a.running || now.Before(g.next) || g.probes < 1-1e-9 || now.Sub(g.asked) > time.Minute {
		return
	}
	var p *peer
	var oldest time.Time
	var well []cand
	down := false // einer ist ausgefallen
	usual := 0. // Favorit
	if a.fav != nil {
		usual = a.fav.stats(now).p50
	}
	for _, k := range l {
		best := k.p.stats(now).p50
		k.p.mu.Lock()
		b, tried := k.p.brk, k.p.tried
		k.p.mu.Unlock()
		switch {
		case b.open && now.Before(b.till) && (best <= 0 || 2*best > usual || now.Sub(b.at) < seconds(t.OpenMin)): // Pause abwarten; kürzer, wenn der Ersatz viel langsamer ist
			down = true
		case b.open:
			down = true
			if p == nil || tried.Before(oldest) {
				p, oldest = k.p, tried
			}
		default:
			well = append(well, k)
		}
	}
	if p == nil && len(well) > 0 {
		p = due(well, a.fav, now)
	}
	if p == nil {
		return
	}
	g.probes--
	every := t.ProbeEvery
	if !down { // zählt mit zum Gesamtbudget, auch bei Schwankungen
		g.credit = max(g.credit-1, 0)
	}
	if down || g.auto || now.Sub(g.changed) < time.Minute {
		every = t.ProbeFast
	}
	g.next = now.Add(time.Duration((.8 + .4*g.random()) * float64(seconds(every))))
	tune := *t
	a.probe(ctx, c, p, now, func(ok bool, ms float64, end time.Time) {
		if !ok {
			p.brk.trip(end, &tune, g.random()) // auch ein bisher nicht gefragter taugt so nicht als Ersatz
			return
		}
		if p.brk.open { // wieder da: es gelten die Werte von vor dem Ausfall, sofern die Probe nicht langsamer war
			p.brk.shut(end)
			p.fail, p.cool = 0, time.Time{}
			p.errs /= 4
			p.loss /= 4
			if len(p.ring) > 0 {
				p.ewma = max(median(p.ring), ms)
			}
		}
	})
}
