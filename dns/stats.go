package main

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Hits zählt Treffer eigener Regeln, unabhängig vom Verlauf.
type Hits struct {
	mu sync.Mutex
	m  map[string]*atomic.Int64
}

func (h *Hits) of(id string) *atomic.Int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m == nil {
		h.m = map[string]*atomic.Int64{}
	}
	a := h.m[id]
	if a == nil {
		a = &atomic.Int64{}
		h.m[id] = a
	}
	return a
}
func (h *Hits) all() map[string]int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := map[string]int64{}
	for k, v := range h.m {
		if n := v.Load(); n > 0 {
			r[k] = n
		}
	}
	return r
}

type Entry struct {
	ID      uint64  `json:"id"`
	T       int64   `json:"t"`
	Name    string  `json:"name"`
	Type    string  `json:"type"`
	App     string  `json:"app,omitempty"`
	Path    string  `json:"path,omitempty"`
	Pid     uint32  `json:"pid,omitempty"`
	Client  string  `json:"client,omitempty"` // nur im LAN-Modus
	Result  string  `json:"result"`           // allowed, blocked, cache, stale, rewrite, local, timeout, failure
	Ms      float64 `json:"ms"`
	LocalMs float64 `json:"localMs,omitempty"` // lokale Annahme bis zur fertigen Antwort
	Up      string  `json:"up,omitempty"`
	List    string  `json:"list,omitempty"`
	Rule    string  `json:"rule,omitempty"`
	RuleID  string  `json:"ruleId,omitempty"`
	Cat     string  `json:"cat,omitempty"`
	Via     string  `json:"via,omitempty"`
	Reason  string  `json:"reason,omitempty"`
	Rcode   string  `json:"rcode,omitempty"`
}

const bins = 128 // Antwortzeiten in Stufen von 9 %, von 0,1 ms bis etwa 6 s

func bin(ms float64) int      { return min(max(int(math.Log(max(ms, .1)/.1)/math.Log(1.09)), 0), bins-1) }
func binMs(i float64) float64 { return .1 * math.Pow(1.09, i+.5) }

type Bucket struct {
	T        int64          `json:"t"` // Sekunden
	Total    int            `json:"n"`
	Blocked  int            `json:"b"`
	Cache    int            `json:"c"`
	Cachable int            `json:"a"` // Anfragen, die der Cache hätte beantworten können
	Errors   int            `json:"e"`
	Pre      int            `json:"p"` // Erneuerungen im Voraus
	PreHits  int            `json:"h"`
	Cats     [5]int         `json:"k"`
	Lat      map[int]uint32 `json:"l,omitempty"`
}

func (b *Bucket) add(o *Bucket) {
	b.Total += o.Total
	b.Blocked += o.Blocked
	b.Cache += o.Cache
	b.Cachable += o.Cachable
	b.Errors += o.Errors
	b.Pre += o.Pre
	b.PreHits += o.PreHits
	for i := range b.Cats {
		b.Cats[i] += o.Cats[i]
	}
	for k, v := range o.Lat {
		if b.Lat == nil {
			b.Lat = map[int]uint32{}
		}
		b.Lat[k] += v
	}
}
func (b *Bucket) quantile(q float64) float64 {
	var n uint32
	for _, v := range b.Lat {
		n += v
	}
	if n == 0 {
		return -1
	}
	want, sum := q*float64(n), 0.
	for i := range bins {
		v := float64(b.Lat[i])
		if v > 0 && sum+v >= want {
			return binMs(float64(i) - .5 + (want-sum)/v)
		}
		sum += v
	}
	return binMs(bins)
}

const logMax = 100000

// Store führt Zähler und Verlauf. Zähler enthalten keine Namen und bleiben auch ohne Verlauf.
type Store struct {
	mu      sync.Mutex
	dir     string
	min     []*Bucket // je Minute, 26 Stunden
	hour    []*Bucket // je Stunde, 31 Tage
	log     []*Entry  // älteste zuerst
	pending []*Entry
	next    uint64
	hours   int
	on      bool
	hits    *Hits
}
type storeFile struct {
	Min  []*Bucket        `json:"min"`
	Hour []*Bucket        `json:"hour"`
	Hits map[string]int64 `json:"hits"`
}

func newStore(dir string, hits *Hits, on bool, hours int) *Store {
	s := &Store{dir: dir, hits: hits, on: on, hours: hours, next: 1}
	_ = os.MkdirAll(filepath.Join(dir, "log"), 0o700)
	var f storeFile
	if ok, _ := get(filepath.Join(dir, "stats"+ext), kindStats, &f, nil); !ok {
		_ = json.Unmarshal(legacy(dir, "stats.json"), &f)
	}
	s.min, s.hour = f.Min, f.Hour
	for k, v := range f.Hits {
		hits.of(k).Store(v)
	}
	s.prune(time.Now())
	take := func(l []*Entry) {
		for _, e := range l {
			e.ID = s.next
			s.next++
			s.log = append(s.log, e)
		}
	}
	if !migrated(dir) {
		old, _ := filepath.Glob(filepath.Join(dir, "log", "*.jsonl"))
		sort.Strings(old)
		for _, p := range old {
			if _, err := os.Stat(strings.TrimSuffix(p, ".jsonl") + ext); err != nil {
				b, _ := os.ReadFile(p)
				take(oldLog(b))
			}
		}
	}
	files, _ := filepath.Glob(filepath.Join(dir, "log", "*"+ext))
	sort.Strings(files)
	for _, p := range files {
		l, err := readLog(p)
		if err != nil && !errors.Is(err, os.ErrPermission) { // abgerissen: der lesbare Teil bleibt, sonst ginge alles Spätere verloren
			_ = os.Remove(p)
			if len(l) > 0 {
				_ = appendLog(p, l)
			}
		}
		take(l)
	}
	if len(s.log) > logMax {
		s.log = append([]*Entry{}, s.log[len(s.log)-logMax:]...)
	}
	return s
}
func bucketAt(l *[]*Bucket, t int64) *Bucket {
	if n := len(*l); n > 0 && (*l)[n-1].T >= t { // auch wenn die Uhr zurückgestellt wurde
		return (*l)[n-1]
	}
	b := &Bucket{T: t}
	*l = append(*l, b)
	return b
}
func (s *Store) count(now time.Time, f func(b *Bucket)) {
	t := now.Unix()
	f(bucketAt(&s.min, t-t%60))
	f(bucketAt(&s.hour, t-t%3600))
}

// add zählt eine Client-Anfrage genau einmal und merkt sie sich, wenn der Verlauf an ist.
func (s *Store) add(e *Entry, now time.Time, cachable, preHit bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.count(now, func(b *Bucket) {
		b.Total++
		if cachable {
			b.Cachable++
		}
		if preHit {
			b.PreHits++
		}
		switch e.Result {
		case "blocked":
			b.Blocked++
			b.Cats[catIndex(e.Cat)]++
		case "cache", "stale":
			b.Cache++
		case "timeout", "failure":
			b.Errors++
		case "allowed":
			if b.Lat == nil {
				b.Lat = map[int]uint32{}
			}
			b.Lat[bin(e.Ms)]++
		}
	})
	if !s.on {
		return
	}
	e.ID = s.next
	s.next++
	s.log = append(s.log, e)
	if len(s.log) > logMax+5000 {
		s.log = append([]*Entry{}, s.log[len(s.log)-logMax:]...)
	}
	s.pending = append(s.pending, e)
}
func (s *Store) prefetched(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.count(now, func(b *Bucket) { b.Pre++ })
}

// name trägt nachträglich ein, welches Programm gefragt hat.
func (s *Store) name(e *Entry, app, path string, pid uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e.App, e.Path, e.Pid = app, path, pid
}

// logFiles nennt alle Verlaufsdateien, auch im Altbestand: Löschen und Aufbewahrungsdauer gelten überall.
func (s *Store) logFiles() (r []string) {
	for _, p := range []string{filepath.Join(s.dir, "log", "*"+ext), filepath.Join(s.dir, "log", "*.jsonl"), filepath.Join(archiveDir(s.dir), "log", "*.jsonl")} {
		l, _ := filepath.Glob(p)
		r = append(r, l...)
	}
	return
}
func (s *Store) prune(now time.Time) {
	cut := func(l []*Bucket, age time.Duration) []*Bucket {
		i := 0
		for i < len(l) && l[i].T < now.Add(-age).Unix() {
			i++
		}
		return append([]*Bucket{}, l[i:]...)
	}
	s.min, s.hour = cut(s.min, 26*time.Hour), cut(s.hour, 31*24*time.Hour)
	old := now.Add(-time.Duration(s.hours) * time.Hour)
	i := 0
	for i < len(s.log) && s.log[i].T < old.UnixMilli() {
		i++
	}
	s.log = append([]*Entry{}, s.log[i:]...)
	for _, f := range s.logFiles() {
		if t, err := time.Parse("2006010215", strings.TrimSuffix(strings.TrimSuffix(filepath.Base(f), ext), ".jsonl")); err != nil || t.Add(time.Hour).Before(old) {
			os.Remove(f)
		}
	}
}

// flush schreibt gebündelt; die letzten Sekunden warten noch auf den Programmnamen.
func (s *Store) flush(now time.Time, all bool) {
	s.mu.Lock()
	n := 0
	for n < len(s.pending) && (all || s.pending[n].T < now.Add(-4*time.Second).UnixMilli()) {
		n++
	}
	files := map[string][]*Entry{}
	for _, e := range s.pending[:n] {
		c := *e // name() trägt vielleicht gleichzeitig noch etwas ein
		k := time.UnixMilli(e.T).UTC().Format("2006010215")
		files[k] = append(files[k], &c)
	}
	s.pending = append([]*Entry{}, s.pending[n:]...)
	on := s.on
	s.mu.Unlock()
	if !on {
		return
	}
	for k, b := range files {
		_ = appendLog(filepath.Join(s.dir, "log", k+ext), b)
	}
}
func (s *Store) save() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = put(filepath.Join(s.dir, "stats"+ext), kindStats, storeFile{s.min, s.hour, s.hits.all()})
}
func (s *Store) settings(on bool, hours int) {
	s.mu.Lock()
	was := s.on
	s.on, s.hours = on, hours
	s.prune(time.Now())
	s.mu.Unlock()
	if was && !on {
		s.clear(false)
	}
}

// clear löscht den Verlauf, auf Wunsch auch die Zähler.
func (s *Store) clear(counters bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.log, s.pending = nil, nil
	for _, f := range s.logFiles() {
		os.Remove(f)
	}
	if counters {
		s.min, s.hour = nil, nil
		s.hits.mu.Lock()
		for _, a := range s.hits.m {
			a.Store(0)
		}
		s.hits.mu.Unlock()
		os.Remove(filepath.Join(s.dir, "stats"+ext))
		os.Remove(lastOf(filepath.Join(s.dir, "stats"+ext)))
	}
}

type Query struct {
	Text   string `json:"text"`
	Result string `json:"result"`
	Cat    string `json:"cat"`
	App    string `json:"app"`
	Since  int64  `json:"since"`
	Offset int    `json:"offset"`
	Limit  int    `json:"limit"`
}

// find liefert die neuesten zuerst.
func (s *Store) find(q Query) (r []Entry, total int) {
	q.Text = strings.ToLower(q.Text)
	r = []Entry{}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.log) - 1; i >= 0; i-- {
		e := s.log[i]
		if e.T < q.Since {
			break
		}
		if q.Result != "" && e.Result != q.Result && !(q.Result == "ok" && e.Result != "blocked" && e.Result != "timeout" && e.Result != "failure") && !(q.Result == "error" && (e.Result == "timeout" || e.Result == "failure")) || q.Cat != "" && e.Cat != q.Cat || q.App != "" && e.App != q.App {
			continue
		}
		if q.Text != "" && !strings.Contains(e.Name, q.Text) && !strings.Contains(strings.ToLower(e.App), q.Text) && !strings.Contains(strings.ToLower(e.Up), q.Text) && !strings.Contains(strings.ToLower(e.List), q.Text) && !strings.Contains(e.Client, q.Text) {
			continue
		}
		if total >= q.Offset && len(r) < q.Limit {
			r = append(r, *e)
		}
		total++
	}
	return
}

type top struct {
	Name    string `json:"name"`
	N       int    `json:"n"`
	Blocked int    `json:"blocked"`
	Path    string `json:"path,omitempty"`
}
type Summary struct {
	From    int64          `json:"from"`
	To      int64          `json:"to"`
	Step    int64          `json:"step"`
	Points  [][2]int       `json:"points"` // zugelassen, blockiert
	Sum     Bucket         `json:"sum"`
	Median  float64        `json:"median"`
	P95     float64        `json:"p95"`
	Mean    float64        `json:"mean"` // über alle Anfragen; was hier selbst beantwortet wird, zählt als 0
	Cats    map[string]int `json:"cats"`
	Domains int            `json:"domains"` // verschiedene, nur aus dem Verlauf; -1 unbekannt
	Top     []top          `json:"top"`
	TopBad  []top          `json:"topBlocked"`
	Apps    []top          `json:"apps"`
}

func (s *Store) summary(hours int, now time.Time) *Summary {
	step := map[int]int64{1: 60, 24: 900, 168: 3600, 720: 14400}[hours]
	if step == 0 {
		hours, step = 24, 900
	}
	to := (now.Unix()/step + 1) * step
	from := to - int64(hours)*3600
	r := &Summary{From: from, To: to, Step: step, Points: make([][2]int, int64(hours)*3600/step), Cats: map[string]int{}, Domains: -1, Top: []top{}, TopBad: []top{}, Apps: []top{}}
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.min
	if hours > 24 {
		src = s.hour
	}
	for _, b := range src {
		if b.T < from || b.T >= to {
			continue
		}
		r.Sum.add(b)
		p := &r.Points[(b.T-from)/step]
		p[0] += b.Total - b.Blocked
		p[1] += b.Blocked
	}
	r.Median, r.P95 = r.Sum.quantile(.5), r.Sum.quantile(.95)
	for i, n := range r.Sum.Lat {
		r.Mean += binMs(float64(i)) * float64(n) / float64(max(r.Sum.Total, 1))
	}
	r.Sum.Lat = nil
	for i, c := range categories {
		r.Cats[c] = r.Sum.Cats[i]
	}
	if s.on {
		names, apps := map[string]*top{}, map[string]*top{}
		for i := len(s.log) - 1; i >= 0 && s.log[i].T >= from*1000; i-- {
			e := s.log[i]
			for k, m := range map[string]map[string]*top{e.Name: names, "\x00" + e.App: apps} {
				k = strings.TrimPrefix(k, "\x00")
				t := m[k]
				if t == nil {
					t = &top{Name: k}
					m[k] = t
				}
				t.N++
				if e.Result == "blocked" {
					t.Blocked++
				}
			}
			if a := apps[e.App]; a.Path == "" {
				a.Path = e.Path
			}
		}
		r.Domains = len(names)
		r.Top = best(names, 10, func(t *top) int { return t.N - t.Blocked })
		r.TopBad = best(names, 10, func(t *top) int { return t.Blocked })
		r.Apps = best(apps, 200, func(t *top) int { return t.N })
	}
	return r
}
func best(m map[string]*top, n int, by func(*top) int) []top {
	l := make([]*top, 0, len(m))
	for _, t := range m {
		if by(t) > 0 {
			l = append(l, t)
		}
	}
	sort.Slice(l, func(a, b int) bool {
		if x, y := by(l[a]), by(l[b]); x != y {
			return x > y
		}
		return l[a].Name < l[b].Name
	})
	r := []top{}
	for i := 0; i < len(l) && i < n; i++ {
		r = append(r, *l[i])
	}
	return r
}
