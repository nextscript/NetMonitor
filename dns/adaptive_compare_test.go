package main

// Vergleich der Modi und Regeln in einer SIMULATION: gleiche Laufzeiten, Fehler und Ankunftszeiten für alle.
// Voller Lauf mit Tabelle: NM_COMPARE=<Datei.md> go test -run AdaptiveCompare . Ohne die Variable ein kurzer Lauf mit Zusicherungen.

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func draw(peer, i int, salt string) float64 { // 0..1, je Resolver und Anfrage immer gleich
	h := fnv.New64a()
	fmt.Fprint(h, salt, peer, "/", i)
	x := h.Sum64()
	x ^= x >> 33
	x *= 0xff51afd7ed558ccd
	x ^= x >> 33
	return float64(x>>11) / (1 << 53)
}

type env struct {
	cold   bool
	run    int
	random bool // Aufträge in zufälligem statt festem Takt
}

const (
	silent  = -1. // antwortet nie
	refuses = -2. // sofortiger Fehler
)

// world: mittlere Laufzeit in ms je Resolver und Zeitpunkt, dazu einmalige Verzögerungen einzelner Anfragen.
type world struct {
	name  string
	mean  func(e env, p int, at time.Duration) float64
	spike func(p, i int) float64
	late  func(at time.Duration, p, i int) bool // diese Frage geht verloren
	gap   time.Duration                         // Abstand der Aufträge, sonst 100 ms
	burst int                                   // so viele Aufträge treffen zugleich ein
	raw   bool                                  // ohne Einschwingzeit, der Start gehört dazu
	shift time.Duration                         // so oft wechselt das Netz: neue Verbindungen, alle Messwerte weg
	dark  bool                                  // zeitweise antwortet niemand: Fehler sind unvermeidlich
	lossy bool                                  // Verlust auf der Leitung: mehr Zusatzabfragen sind gewollt
	added bool                                  // erst für G hinzugekommen
	some  bool                                  // auch ein Resolver allein kann ihn bedienen: Zielwerte für Einzelausfall gelten nicht
}

var usual = [3]float64{12, 18, 25}

// down: Der Schnellste ist in einem Teil jeder Periode gestört; Kaltstarts liegen über die Periode verteilt.
func down(period, from, to time.Duration, how float64, who int) func(env, int, time.Duration) float64 {
	return func(e env, p int, at time.Duration) float64 {
		if e.cold {
			at += time.Duration(e.run) * 7 * time.Second
		}
		if x := at % period; p < who && x >= from && x < to {
			return how
		}
		return usual[p]
	}
}
func worlds() []world {
	s := time.Second
	even := func(_ env, p int, _ time.Duration) float64 { return usual[p] }
	return []world{
		{name: "Stabil", mean: even},
		{name: "Einzelne Spitzen", mean: even, spike: func(p, i int) float64 {
			if draw(p, i, "s") < [3]float64{.03, .01, .01}[p] {
				return 200 + 400*draw(p, i, "t")
			}
			return 0
		}},
		{name: "Wiederkehrende Spitzen", mean: func(e env, p int, at time.Duration) float64 {
			if e.cold {
				at += time.Duration(e.run) * 1700 * ms
			}
			if p == 0 && at%(20*s) < 2*s {
				return 250
			}
			return usual[p]
		}},
		{name: "Vollausfall Primär", mean: func(e env, p int, at time.Duration) float64 {
			from := 300 * s
			if e.cold {
				from = time.Duration(1+e.run%7) * s
			}
			if p == 0 && at >= from {
				return silent
			}
			return usual[p]
		}},
		{name: "Wiederkehrender Ausfall", mean: down(60*s, 50*s, 60*s, silent, 1)},
		{name: "Sofortige Fehlerantwort", mean: down(60*s, 50*s, 60*s, refuses, 1)},
		{name: "Ausfall nach Dienststart", raw: true, mean: func(e env, p int, at time.Duration) float64 {
			if p == 0 && at >= time.Duration(e.run%10)*100*ms && at < 20*s {
				return silent
			}
			return usual[p]
		}},
		{name: "Gleichzeitig beim Kaltstart", raw: true, burst: 20, mean: func(e env, p int, at time.Duration) float64 {
			if p == 0 && e.run%2 == 0 && at < 20*s {
				return silent
			}
			return usual[p]
		}},
		{name: "Erholung nach Ausfall", mean: func(e env, p int, at time.Duration) float64 {
			if e.cold && p == 0 && at < 3*s || !e.cold && p == 0 && at%(300*s) >= 200*s && at%(300*s) < 230*s {
				return silent
			}
			return usual[p]
		}},
		{name: "Wechselnde Latenzen", mean: func(e env, p int, at time.Duration) float64 {
			x := at.Seconds()/120 + float64(p)/3
			if e.cold {
				x += float64(e.run) * .13
			}
			return 26 + 14*math.Sin(2*math.Pi*x)
		}},
		// Gegenprobe: andere Laufzeiten, Streuung und Zeiten als oben, erst nach dem Entwurf der Varianten ergänzt
		{name: "Gegenprobe wenig Verkehr mit Spitzen und Ausfall", gap: 1300 * ms, mean: func(e env, p int, at time.Duration) float64 {
			if e.cold && p == 0 && at >= time.Duration(3+e.run%17)*s && at < time.Duration(40+e.run%17)*s || !e.cold && p == 0 && at%(1700*s) >= 900*s && at%(1700*s) < 960*s {
				return silent
			}
			return [3]float64{31, 37, 55}[p]
		}, spike: func(p, i int) float64 {
			if draw(p, i, "g") < .08 {
				return 90 + 700*draw(p, i, "h")
			}
			return 0
		}},
		{name: "Gegenprobe Pausen und Ausfall", gap: 25 * s, burst: 6, mean: func(e env, p int, at time.Duration) float64 {
			if e.cold {
				at += time.Duration(e.run) * 97 * s
			}
			if x := at % (1900 * s); p == 0 && x >= 700*s && x < 1300*s {
				return silent
			}
			return [3]float64{22, 24, 80}[p] * (1 + .5*draw(p, int(at/(40*s)), "w"))
		}, spike: func(p, i int) float64 {
			if draw(p, i, "k") < .05 {
				return 60 + 300*draw(p, i, "l")
			}
			return 0
		}},
		{name: "Zwei fallen zugleich aus", some: true, mean: down(60*s, 50*s, 60*s, silent, 2)},
		// Für den Vergleich F gegen G ergänzt, bevor es Ergebnisse von G gab
		{name: "Hohe Latenzen", added: true, mean: func(_ env, p int, _ time.Duration) float64 { return [3]float64{180, 220, 300}[p] }},
		{name: "Niedrige Latenzen", added: true, mean: func(_ env, p int, _ time.Duration) float64 { return [3]float64{3, 4, 9}[p] }},
		{name: "Stark schwankend", added: true, mean: even, spike: func(p, i int) float64 { // schwerer Schwanz wie bei Namen, die der Resolver erst suchen muss
			return usual[p] * math.Exp(.9*math.Sqrt(-2*math.Log(1-draw(p, i, "u")))*math.Cos(2*math.Pi*draw(p, i, "v")))
		}},
		{name: "Paketverlust 5 %", added: true, lossy: true, mean: even, spike: func(p, i int) float64 {
			if draw(p, i, "x") < .05 {
				return 3600e3
			}
			return 0
		}},
		{name: "Paketverlust 20 % in Schüben", added: true, lossy: true, mean: even, late: func(at time.Duration, p, i int) bool {
			return at%(200*s) < 60*s && draw(p, i, "y") < .2
		}},
		{name: "Langsame Ersatzresolver", added: true, mean: func(e env, p int, at time.Duration) float64 {
			if e.cold {
				at += time.Duration(e.run) * 7 * s
			}
			if p == 0 && at%(90*s) >= 60*s {
				return silent
			}
			return [3]float64{14, 480, 620}[p]
		}},
		{name: "Geringes Volumen", added: true, gap: 12 * s, mean: down(1800*s, 900*s, 1200*s, silent, 1)},
		{name: "Hohes Volumen", added: true, gap: 5 * ms, mean: down(40*s, 20*s, 30*s, silent, 1)},
		{name: "Leerlauf und Lastspitzen", added: true, gap: 4 * s, burst: 100, mean: down(1900*s, 700*s, 1300*s, silent, 1)},
		{name: "Netzwechsel", added: true, shift: 120 * s, mean: func(e env, p int, at time.Duration) float64 {
			if at%(120*s) < 1500*ms && at > 100*s { // kurz ist niemand erreichbar
				return refuses
			}
			return usual[(p+int(at/(120*s))+e.run)%3]
		}, some: true, dark: true},
	}
}
func (w *world) lag(e env, p, i int, at time.Duration) (time.Duration, error) {
	m := w.mean(e, p, at)
	switch m {
	case silent:
		return time.Hour, nil
	case refuses:
		return 2 * ms, errors.New("refused")
	}
	if w.late != nil && w.late(at, p, i) {
		return time.Hour, nil
	}
	if w.spike != nil {
		if x := w.spike(p, i); x > 0 {
			m = x
		}
	}
	if m >= 3600e3 {
		return time.Hour, nil
	}
	return time.Duration(m * (1 + .25*(draw(p, i, "a")+draw(p, i, "b")-1)) * float64(ms)), nil
}

type variant struct{ name, mode string }

func variants() []variant {
	all := []variant{{"Auto", "auto"}, {"Parallel", "parallel"}, {"F", "adaptive"}, {"G", plus}}
	if x := os.Getenv("NM_ONLY"); x != "" {
		return slices.DeleteFunc(all, func(v variant) bool { return !slices.Contains(strings.Split(x, ","), v.name) })
	}
	return all
}

type outcome struct {
	lat                        []float64
	jobs, fails, tries, probes int64
	hedges, vain               int64 // Zweitanfragen; davon unnötig, weil der Erste trotzdem schneller war
	moves, needless, denied    int64
	credits, wakes, lates      int64     // wodurch die Zweitanfrage erlaubt war
	stuck                      int       // höchstens so viele warteten zugleich ohne Budget
	bytes                      int64     // DNS-Nutzdaten beider Richtungen
	flips                      int64     // Wechsel zwischen eigener und Auto-Auswahl
	sum                        float64   // ms
	left                       []float64 // s vom Beginn eines Ausfalls, bis ein anderer Favorit ist
	expired                    int64     // Zeitüberschreitungen
	back                       []float64 // s vom Ende eines Ausfalls, bis der Schnellste wieder Favorit ist
}

func (o *outcome) over(ms float64) int { return len(o.lat) - sort.SearchFloat64s(o.lat, ms+1e-6) }
func (o *outcome) q(p float64) float64 { return quantile(o.lat, p) }
func (o *outcome) extra() float64      { return 100 * (float64(o.tries+o.probes)/float64(o.jobs) - 1) }

// truth: was jeder Resolver auf diese Frage geantwortet hätte.
func truth(w world, e env, i int, d, now time.Duration) (s []string) {
	for p := range 3 {
		x, err := w.lag(e, p, i, now-d)
		s = append(s, fmt.Sprintf("U%d %v %v", p, x, err))
	}
	return
}

type phase struct {
	at           time.Duration
	event, state string
}

// play: Auftrag i trifft fest zum Zeitpunkt i*100 ms ein, egal wie lange die vorigen brauchen.
func play(t *testing.T, w world, v variant, e env, jobs, skip int, o *outcome, log func(line string)) {
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()
		var mu sync.Mutex
		var l []*sim
		asked := [3]map[int]int{{}, {}, {}}
		for p := range 3 {
			l = append(l, &sim{plan: func(q *dns.Msg) (time.Duration, func(*dns.Msg), error) {
				i := 0
				if _, err := fmt.Sscanf(q.Question[0].Name, "n%d.", &i); err != nil {
					i = 1<<30 + int(time.Since(began)/time.Second)
				}
				mu.Lock()
				asked[p][i]++
				if n := asked[p][i]; n > 1 && i < 1<<30 {
					i += (n - 1) * 100000000 // eine Wiederholung hat ihr eigenes Los
				}
				mu.Unlock()
				d, err := w.lag(e, p, i, time.Since(began))
				return d, nil, err
			}})
		}
		r := pool(func(c *Config) { c.Strategy = v.mode }, l...)
		tick := 0
		r.ad.g.rnd = func() float64 { tick++; return draw(8, tick+100000*e.run, "rnd") }
		r.ad.pause = func() time.Duration { // gleiche Zufallsfolge für alle
			tick++
			return 50*time.Second + time.Duration(draw(9, tick+1000*e.run, "tick")*20)*time.Second
		}
		counting := false
		steps, waiting, hedged := map[string][]phase{}, map[string]bool{}, map[string]string{}
		r.ad.watch = func(event string, q *dns.Msg, x *view) {
			mu.Lock()
			defer mu.Unlock()
			id := q.Question[0].Name
			if event == "denied" {
				waiting[id] = true
			} else if event != "start" {
				delete(waiting, id)
			}
			if why, ok := strings.CutPrefix(event, "hedge "); ok {
				hedged[id] = x.name
				if counting {
					o.hedges++
					switch why {
					case "credit":
						o.credits++
					case "lost":
						o.wakes++
					case "late":
						o.lates++
					}
				}
			}
			if counting && event == "denied" {
				o.denied++
				o.stuck = max(o.stuck, len(waiting))
			}
			if log != nil {
				r.ad.mu.Lock() // dieselbe Reihenfolge wie im Dienst
				x.p.mu.Lock()
				s := fmt.Sprintf("Favorit %s, Budget %.1f, %d Messungen, %d Niederlagen in Folge, %d Fehler in Folge, zurückgestellt %v, Frist %v, Zweitanfrage nach %v", x.name, float64(r.ad.credit)/10, len(x.p.ring), x.p.behind, x.p.fail, x.p.out, x.s.limit(x.p.back), x.s.hedge())
				x.p.mu.Unlock()
				r.ad.mu.Unlock()
				n := q.Question[0].Name
				steps[n] = append(steps[n], phase{time.Since(began), event, s})
			}
		}
		count := func() (n, b, d int64) {
			for _, x := range l {
				n, b, d = n+x.n.Load(), b+x.probe.Load(), d+x.bytes.Load()
			}
			return
		}
		fav := func() int {
			r.mu.Lock()
			p := r.current
			r.mu.Unlock()
			if v.mode == "adaptive" || v.mode == plus {
				r.ad.mu.Lock()
				if v.mode == "adaptive" || !r.ad.g.auto || p == nil {
					p = r.ad.fav
				}
				r.ad.mu.Unlock()
			}
			for i, x := range r.peers {
				if x == p {
					return i
				}
			}
			return -1
		}
		var n0, b0, d0 int64
		var wg sync.WaitGroup
		last, was, ended, fell, nets := -1, usual[0], time.Duration(-1), time.Duration(-1), 0
		size, gap := max(w.burst, 1), w.gap
		if gap == 0 {
			gap = 100 * ms
		}
		ticked := time.Duration(-5) * time.Second
		for i := 0; i < jobs+skip; i++ {
			if i == skip {
				n0, b0, d0 = count()
				mu.Lock()
				counting = true
				mu.Unlock()
			}
			at := time.Since(began)
			if w.shift > 0 && int(at/w.shift) > nets {
				nets++
				r.mu.Lock()
				for k, x := range r.peers {
					r.peers[k] = &peer{u: x.u, x: x.x}
				}
				r.current = nil
				r.mu.Unlock()
				r.ad.halt()
			}
			for ; i%size == 0 && ticked+5*time.Second <= at; ticked += 5 * time.Second {
				r.tick(context.Background(), time.Now(), func() bool { return true })
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				name := fmt.Sprintf("n%d.example", e.run*100000+i)
				a, err, d := timed(r, name)
				mu.Lock()
				defer mu.Unlock()
				delete(waiting, name+".")
				if i >= skip && a != nil && hedged[name+"."] == a.up {
					o.vain++
				}
				if i >= skip {
					o.lat = append(o.lat, float64(d)/float64(ms))
					o.sum += float64(d) / float64(ms)
					if err != nil {
						o.fails++
						if timedOut(err) {
							o.expired++
						}
					}
					if d >= time.Second || err != nil {
						if log != nil {
							s := fmt.Sprintf("Auftrag %d (Start %d): %v, Antwortfehler %v\n    Laufzeiten: %v\n", i, e.run, d, err, truth(w, e, e.run*100000+i, d, time.Since(began)))
							for _, x := range steps[name+"."] {
								s += fmt.Sprintf("    %8v %-12s %s\n", x.at, x.event, x.state)
							}
							log(s)
						}
					}
				}
			}()
			if (i+1)%size == 0 {
				rest := time.Duration(size) * gap
				if e.random { // zufälliger Takt mit demselben Mittel, für alle Varianten gleich
					rest = time.Duration(-math.Log(1-draw(7, i+e.run*100000, "takt")) * float64(rest))
				}
				for ; rest > 5*time.Second; rest -= 5 * time.Second { // der Dienst tickt auch in Pausen
					time.Sleep(5 * time.Second)
					r.tick(context.Background(), time.Now(), func() bool { return true })
					ticked = time.Since(began)
				}
				time.Sleep(rest)
			}
			// Wechsel und Erholung
			now := time.Since(began)
			m := w.mean(e, 0, now)
			if was >= 0 && m < 0 && fav() == 0 {
				fell = now
			}
			if fell >= 0 && fav() > 0 {
				if i >= skip {
					o.left = append(o.left, (now - fell).Seconds())
				}
				fell = -1
			}
			if was < 0 && m >= 0 {
				ended, fell = now, -1
			} else if m < 0 {
				ended = -1
			}
			was = m
			f := fav()
			if i >= skip && f >= 0 {
				if last >= 0 && f != last {
					o.moves++
					if x, y := w.mean(e, last, now), w.mean(e, f, now); x >= 0 && (y < 0 || x <= y) {
						o.needless++
					}
				}
				if ended >= 0 && f == 0 {
					o.back = append(o.back, (now - ended).Seconds())
					ended = -1
				}
			}
			if f >= 0 {
				last = f
			}
		}
		wg.Wait()
		n, b, d := count()
		o.flips += int64(r.ad.g.flips)
		o.tries, o.probes, o.bytes, o.jobs = o.tries+n-n0, o.probes+b-b0, o.bytes+d-d0, o.jobs+int64(jobs)
		r.ad.halt()
	})
}
func measure(t *testing.T, w world, v variant, cold, random bool, scale int, log func(string)) *outcome {
	o := &outcome{}
	if cold {
		for i := range 100 / scale {
			play(t, w, v, env{true, i + 1, random}, 100, 0, o, log)
		}
	} else {
		skip := 1000
		if w.raw {
			skip = 0
		}
		play(t, w, v, env{random: random}, 10000/scale, skip/scale, o, log)
	}
	sort.Float64s(o.lat)
	sort.Float64s(o.back)
	return o
}

// Ablaufprotokoll aller Ausreißer ab einer Sekunde: NM_TRACE=1 go test -v -run AdaptiveTrace .
func TestAdaptiveTrace(t *testing.T) {
	if os.Getenv("NM_TRACE") == "" {
		t.Skip("nur auf Wunsch")
	}
	for _, v := range variants() {
		if v.mode != "adaptive" && v.mode != plus {
			continue
		}
		for _, w := range worlds() {
			for _, cold := range []bool{false, true} {
				n := 0
				kind := map[string]int{}
				o := measure(t, w, v, cold, os.Getenv("NM_TRACE") == "zufall", 1, func(s string) {
					n++
					k := "mit Zweitanfrage"
					if strings.Contains(s, " denied ") {
						k = "Budget leer"
					} else if !strings.Contains(s, " hedge ") {
						k = "nie versucht"
					}
					if kind[k]++; kind[k] <= 2 || !strings.Contains(s, "Antwortfehler <nil>") {
						t.Log(w.name, "kalt:", cold, k, "\n"+s)
					}
				})
				t.Log("==", w.name, "kalt:", cold, "Ausreißer:", n, kind, "Max", o.q(1))
			}
		}
	}
}

var head = "| Variante | P50 | P95 | P99 | P99,9 | Max | >50 | >100 | >250 | >500 | >1000 | >2000 ms | Fehler | Versuche | Zweit | davon unnötig | Gutschrift | Weckruf | nach 300 ms | Budget leer | blockiert max | Proben | Zusatz | KB | Wechsel | unnötig | Erholung s | Mittel | Zeitüberschr. | Umschalten s | Strategiewechsel |\n|" + strings.Repeat("---|", 31) + "\n"

func (o *outcome) line(name string) string {
	back, left := "–", "–"
	if len(o.left) > 0 {
		left = fmt.Sprintf("%.1f", median(o.left))
	}
	if len(o.back) > 0 {
		back = fmt.Sprintf("%.1f", median(o.back))
	}
	return fmt.Sprintf("| %s | %.1f | %.1f | %.1f | %.1f | %.1f | %d | %d | %d | %d | %d | %d | %.2f %% | %.3f | %d | %d | %d | %d | %d | %d | %d | %d | %.1f %% | %d | %d | %d | %s | %.2f | %.3f %% | %s | %d |\n", name, o.q(.5), o.q(.95), o.q(.99), o.q(.999), o.q(1), o.over(50), o.over(100), o.over(250), o.over(500), o.over(1000), o.over(2000), 100*float64(o.fails)/float64(o.jobs), float64(o.tries)/float64(o.jobs), o.hedges, o.vain, o.credits, o.wakes, o.lates, o.denied, o.stuck, o.probes, o.extra(), o.bytes/1024, o.moves, o.needless, back, o.sum/float64(o.jobs), 100*float64(o.expired)/float64(o.jobs), left, o.flips)
}
func report(t *testing.T, b string) {
	if file := os.Getenv("NM_COMPARE"); file != "" {
		f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		_, _ = f.WriteString(b)
	}
}

// missed: Die Zielwerte gelten für F und G gleich, in allen Szenarien, mit denen F entwickelt wurde. Dort scheitert auch F daran, im vollen
// Lauf bekanntermaßen (Ursache: TestAdaptiveSlowSpare). In den für G hinzugekommenen Szenarien ist F nur Vergleichswert und wird berichtet.
func missed(t *testing.T, v variant, w world) func(...any) {
	return func(a ...any) {
		a = append([]any{v.name, "verfehlt:"}, a...)
		if v.mode == plus || !w.added || os.Getenv("NM_STRICT") != "" {
			t.Error(a...)
		} else {
			t.Log(a...)
		}
	}
}
func TestAdaptiveCompare(t *testing.T) {
	scale := 5
	if os.Getenv("NM_COMPARE") != "" {
		scale = 1
	}
	for _, random := range []bool{false, true} {
		for _, cold := range []bool{true, false} {
			for _, w := range worlds() {
				start, pace := "Dauerbetrieb, 10.000 Aufträge", "fester Takt"
				if cold {
					start = "100 Kaltstarts mit je 100 Aufträgen"
				}
				if random {
					pace = "zufälliger Takt"
				}
				b := fmt.Sprintf("\n### %s – %s, %s (Simulation)\n\n", w.name, start, pace) + head
				for _, v := range variants() {
					if scale > 1 && v.mode != "adaptive" && v.mode != plus {
						continue
					}
					o := measure(t, w, v, cold, random, scale, nil)
					b += o.line(v.name)
					if (v.mode == "adaptive" || v.mode == plus) && (o.fails > 0 && !w.dark || o.over(2000) > 0 && !w.some || !cold && w.gap == 0 && !w.lossy && o.extra() > 10) {
						missed(t, v, w)(w.name, start, pace, "Fehler:", o.fails, "über 2 s:", o.over(2000), "Zusatz %:", o.extra())
					}
				}
				report(t, b)
			}
		}
	}
}

// Gleichzeitige Anfragen mit verschiedenen Namen gleich beim Start oder nach kurzem Betrieb.
func TestAdaptiveBurst(t *testing.T) {
	total := 1000
	if os.Getenv("NM_COMPARE") != "" {
		total = 10000
	}
	for _, x := range []struct {
		name string
		from time.Duration // ab dann schweigt der Primäre
		all  bool
	}{{"Primär schweigt ab Start", 0, false}, {"Primär schweigt nach der ersten Welle", 500 * ms, false}, {"alles gesund", time.Hour, false}} {
		for _, size := range []int{1, 5, 10, 25, 50, 100} {
			b := fmt.Sprintf("\n### %d gleichzeitig, %s (Simulation)\n\n", size, x.name) + head
			for _, v := range variants() {
				w := world{burst: size, raw: true, mean: func(e env, p int, at time.Duration) float64 {
					if p == 0 && at >= x.from {
						return silent
					}
					return usual[p]
				}}
				o := &outcome{}
				jobs := 5 * size // fünf Wellen je Kaltstart
				w.gap = time.Second / time.Duration(size)
				for i := range total / jobs {
					play(t, w, v, env{cold: true, run: i + 1}, jobs, 0, o, nil)
				}
				sort.Float64s(o.lat)
				b += o.line(v.name)
				if (v.mode == "adaptive" || v.mode == plus) && (o.fails > 0 || o.q(1) > 100) {
					missed(t, v, w)(size, x.name, "Fehler:", o.fails, "Max:", o.q(1))
				}
			}
			report(t, b)
		}
	}
}

// Gleiche Namen: ein gemeinsames Rennen, egal wie viele fragen.
func TestAdaptiveSameName(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := after(time.Hour), after(12*ms)
		r := pool(nil, a, b)
		s := &Server{res: r, cache: newCache(1 << 20), flights: map[cacheKey]*flight{}}
		s.cfg.Store(r.c)
		var wg sync.WaitGroup
		at := time.Now()
		for range 100 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := s.fetch(context.Background(), cacheKey{"same.example", dns.TypeA, false, false}, false); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		eq(t, time.Since(at), 62*ms)
		eq(t, a.n.Load()+b.n.Load(), int64(2))
	})
}

// Zehn weitere Seeds je Szenario im Dauerbetrieb: Mittel und Streuung, damit Einzelläufe nicht täuschen.
func TestAdaptiveSeeds(t *testing.T) {
	if os.Getenv("NM_SEEDS") == "" {
		t.Skip("nur auf Wunsch")
	}
	for _, w := range worlds() {
		for _, v := range variants() {
			var p95, p99, p999, top, over, extra, moves, fails float64
			var each []string
			for s := range 10 {
				o := &outcome{}
				play(t, w, v, env{run: 50 + s, random: s%2 == 1}, 10000, 1000, o, nil)
				sort.Float64s(o.lat)
				p95, p99, p999, top = p95+o.q(.95)/10, p99+o.q(.99)/10, p999+o.q(.999)/10, max(top, o.q(1))
				over, extra, moves, fails = over+float64(o.over(1000)), extra+o.extra()/10, moves+float64(o.moves)/10, fails+float64(o.fails)
				each = append(each, fmt.Sprintf("%.0f", o.q(.99)))
			}
			t.Logf("%-50s %-15s P95 %6.1f P99 %6.1f P99,9 %6.1f Max %6.0f >1s %3.0f Zusatz %4.1f%% Wechsel %5.1f Fehler %2.0f  P99 je Seed %s", w.name, v.name, p95, p99, p999, top, over, extra, moves, fails, strings.Join(each, " "))
		}
	}
}

// Die Ursache des früheren Fehlschlags im vollen Vergleich, auf einen Auftrag verdichtet: Einer schweigt, die beiden anderen antworten,
// aber erst nach 500 bis 580 ms. F bricht beide nach 300 ms ab und wartet dann auf den Stummen; G lässt sie weiterlaufen.
func TestAdaptiveSlowSpare(t *testing.T) {
	for _, x := range []struct {
		mode string
		ok   bool
	}{{"adaptive", false}, {plus, true}} {
		synctest.Test(t, func(t *testing.T) {
			a, b, c := after(time.Hour), after(581*ms), after(499*ms)
			r := pool(func(c *Config) { c.Strategy = x.mode }, a, b, c)
			for i, m := range []float64{200, 37, 55} {
				r.peers[i].fill(200, m, time.Now())
			}
			r.ad.fav = r.peers[1]
			_, err, d := timed(r, "a.example")
			eq(t, err == nil, x.ok, x.mode, d)
			if x.ok {
				eq(t, d <= 581*ms, true, d)
			}
		})
	}
}
