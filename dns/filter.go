package main

import (
	"bufio"
	"io"
	"math/bits"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

// Reihenfolge zugleich Rang: Steht eine Domain in mehreren Listen, zählt die erste passende Kategorie.
var categories = []string{"malware", "telemetry", "tracking", "ads", "other"}

func catIndex(c string) int {
	for i, x := range categories {
		if x == c {
			return i
		}
	}
	return len(categories) - 1
}

const (
	exactBlock = iota
	subBlock
	wildBlock
	exactAllow
	subAllow
	wildAllow
	kinds
)

// listSet ist eine Menge von Listen, ein Bit je Liste, so lang wie nötig. Wird nie verändert, nur ersetzt.
type listSet []uint64

func oneList(i int) listSet { return listSet(nil).with(i) }
func (s listSet) with(i int) listSet {
	n := make(listSet, max(len(s), i>>6+1))
	copy(n, s)
	n[i>>6] |= 1 << (i & 63)
	return n
}
func (s listSet) has(i int) bool { return i>>6 < len(s) && s[i>>6]&(1<<(i&63)) != 0 }
func (s listSet) any() bool {
	for _, w := range s {
		if w != 0 {
			return true
		}
	}
	return false
}
func (s listSet) meets(o listSet) bool {
	for i := range min(len(s), len(o)) {
		if s[i]&o[i] != 0 {
			return true
		}
	}
	return false
}
func (s listSet) and(o listSet) listSet {
	if !s.meets(o) {
		return nil
	}
	n := make(listSet, min(len(s), len(o)))
	for i := range n {
		n[i] = s[i] & o[i]
	}
	return n
}
func (s listSet) or(o listSet) listSet {
	if len(s) < len(o) {
		s, o = o, s
	}
	if len(o) == 0 {
		return s
	}
	n := append(listSet(nil), s...)
	for i := range o {
		n[i] |= o[i]
	}
	return n
}
func (s listSet) size() (n int) {
	for _, w := range s {
		n += bits.OnesCount64(w)
	}
	return
}

// first ist die Liste, die am weitesten oben steht; nur für nicht leere Mengen.
func (s listSet) first() int {
	for i, w := range s {
		if w != 0 {
			return i<<6 + bits.TrailingZeros64(w)
		}
	}
	return 0
}

type masks [kinds]listSet // je Art: welche Listen diese Regel enthalten

type entry struct {
	off uint32
	n   uint8
	set uint32
}

type step struct {
	set        uint32
	kind, list int
}

// table speichert Domains platzsparend: ein Bytefeld, kurze Einträge und ein Index mit offener Adressierung.
type table struct {
	blob []byte
	ents []entry
	idx  []uint32
	sets []masks
	ids  map[step]uint32 // schon bekannte Schritte: Menge plus Liste ergibt Menge
}

func newTable() *table {
	return &table{idx: make([]uint32, 1024), sets: []masks{{}}, ids: map[step]uint32{}}
}
func hash(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h = (h ^ uint64(s[i])) * 1099511628211
	}
	return h ^ h>>29
}
func (t *table) name(e *entry) string { return string(t.blob[e.off : e.off+uint32(e.n)]) }
func (t *table) slot(s string) (int, *entry) {
	m := uint64(len(t.idx) - 1)
	for i := hash(s) & m; ; i = (i + 1) & m {
		k := t.idx[i]
		if k == 0 {
			return int(i), nil
		}
		e := &t.ents[k-1]
		if int(e.n) == len(s) && string(t.blob[e.off:e.off+uint32(e.n)]) == s {
			return int(i), e
		}
	}
}
func (t *table) grow(set uint32, kind, list int) uint32 {
	k := step{set, kind, list}
	id, ok := t.ids[k]
	if !ok {
		m := t.sets[set]
		m[kind] = m[kind].with(list)
		id = uint32(len(t.sets))
		t.sets = append(t.sets, m)
		t.ids[k] = id
	}
	return id
}

// add meldet, ob diese Liste die Regel zum ersten Mal nennt.
func (t *table) add(s string, kind, list int) bool {
	i, e := t.slot(s)
	if e == nil {
		if len(t.ents)*10 > len(t.idx)*6 {
			t.idx = make([]uint32, len(t.idx)*2)
			for k := range t.ents {
				j, _ := t.slot(t.name(&t.ents[k]))
				t.idx[j] = uint32(k + 1)
			}
			i, _ = t.slot(s)
		}
		t.ents = append(t.ents, entry{off: uint32(len(t.blob)), n: uint8(len(s))})
		t.blob = append(t.blob, s...)
		t.idx[i] = uint32(len(t.ents))
		e = &t.ents[len(t.ents)-1]
	}
	if t.sets[e.set][kind].has(list) {
		return false
	}
	e.set = t.grow(e.set, kind, list)
	return true
}

type listStat struct {
	Lines       int `json:"lines"`
	Rules       int `json:"rules"`    // Regeln, wie sie in der Datei stehen
	Used        int `json:"used"`     // davon wirksam, jede nur einmal gezählt
	Repeated    int `json:"repeated"` // stehen schon weiter oben
	Invalid     int `json:"invalid"`
	Unsupported int `json:"unsupported"`
	Unique      int `json:"unique"` // nur in dieser Liste
	Share       int `json:"share"`  // Sperrregeln, die hier zuerst stehen; über alle Listen ergibt das Filter.Count
}
type listRegex struct {
	re    *regexp.Regexp
	src   string
	list  int
	allow bool
}
type userRule struct {
	r    *Rule
	re   *regexp.Regexp
	hits *atomic.Int64
}

// Filter ist nach dem Bauen unveränderlich und wird als Ganzes ausgetauscht.
type Filter struct {
	t      *table
	lists  []List
	stats  []listStat
	regex  []listRegex
	block  listSet // Listen, die gelten (sperren oder erlauben), nicht nur einordnen
	white  listSet // davon Whitelist-Listen; sie schlagen auch die eigene Blacklist
	Count  int     // verschiedene aktive Sperrregeln
	user   [2]map[string]*userRule
	userRe []*userRule
	text   *Own   // eigene Regeln als Text
	walls  string // siehe walls.go
}
type Verdict struct {
	Blocked bool   `json:"blocked"`
	Reason  string `json:"reason"` // "", user-allow, user-block, list, list-allow, wall
	Rule    string `json:"rule,omitempty"`
	RuleID  string `json:"ruleId,omitempty"`
	List    string `json:"list,omitempty"`
	Cat     string `json:"cat,omitempty"`
	Via     string `json:"via,omitempty"` // gesperrt wegen dieses Alias-Ziels
}

type listMatch struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"` // block or allow
}

// findLists verwendet den aktiven Filterindex; es werden keine Listen neu geladen.
func (f *Filter) findLists(name string) []listMatch {
	all, _, _, _, allowed := f.lookup(name)
	rows := []listMatch{}
	for i, l := range f.lists {
		if all.has(i) {
			rows = append(rows, listMatch{l.ID, l.Name, "block"})
		}
		if allowed.has(i) {
			rows = append(rows, listMatch{l.ID, l.Name, "allow"})
		}
	}
	return rows
}

func newFilter() *Filter { return &Filter{t: newTable()} }

type parsed int

const (
	skip parsed = iota
	ok
	invalid
	unsupported
	idle // Eintrag ohne Wirkung, etwa localhost
)

var systemNames = map[string]bool{"localhost": true, "localhost.localdomain": true, "local": true, "broadcasthost": true, "ip6-localhost": true, "ip6-loopback": true, "ip6-localnet": true, "ip6-mcastprefix": true, "ip6-allnodes": true, "ip6-allrouters": true, "ip6-allhosts": true, "0.0.0.0": true}

// parseLine zerlegt eine Zeile in Domain und Art. Bei Ausdrücken steht der Ausdruck in re.
func parseLine(s string, emit func(domain string, kind int), regex func(src string, allow bool) bool) parsed {
	s = strings.TrimSpace(strings.TrimPrefix(s, "\ufeff"))
	if s == "" || s[0] == '#' || s[0] == '!' || s[0] == ';' || (s[0] == '[' && strings.HasSuffix(s, "]")) {
		if h := strings.TrimLeft(s, "#"); h == "" || h[0] == ' ' || h[0] == '\t' {
			return skip // Kommentar oder Überschrift
		}
		if strings.HasPrefix(s, "##") || strings.HasPrefix(s, "#@") || strings.HasPrefix(s, "#?") {
			return unsupported // kosmetische Regel
		}
		return skip
	}
	if strings.Contains(s, "##") || strings.Contains(s, "#@#") || strings.Contains(s, "#?#") || strings.Contains(s, "#$#") {
		return unsupported
	}
	allow := strings.HasPrefix(s, "@@")
	body := strings.TrimPrefix(s, "@@")
	if len(body) > 1 && body[0] == '/' {
		e := strings.LastIndexByte(body, '/')
		if e < 1 || (body[e+1:] != "" && body[e+1:] != "$important") {
			return unsupported
		}
		if !regex(body[1:e], allow) {
			return unsupported
		}
		return ok
	}
	if strings.HasPrefix(body, "|| ") {
		body = "||" + strings.TrimSpace(body[2:])
	}
	if body != "" && body[0] == '^' { // Pi-hole: der ganze Eintrag ist ein Ausdruck
		if !regex(body, allow) {
			return unsupported
		}
		return ok
	}
	if i := strings.Index(body, " #"); i > 0 {
		body = strings.TrimSpace(body[:i])
	}
	if f := strings.Fields(body); len(f) > 1 { // Hosts-Datei
		if !isIP(f[0]) || allow {
			return invalid
		}
		if f[0] != "0.0.0.0" && f[0] != "127.0.0.1" && f[0] != "::" && f[0] != "::1" && f[0] != "::0" {
			return unsupported // Umleitung auf eine fremde Adresse
		}
		r := idle
		for _, h := range f[1:] {
			if h[0] == '#' {
				break
			}
			if systemNames[strings.ToLower(h)] {
				continue
			}
			n := normal(h)
			if n == "" || isIP(n) {
				return invalid
			}
			kind := exactBlock
			if f[0] == "0.0.0.0" || f[0] == "127.0.0.1" {
				kind = subBlock
			}
			emit(n, kind)
			r = ok
		}
		return r
	}
	mod := ""
	if i := strings.IndexByte(body, '$'); i >= 0 {
		body, mod = body[:i], body[i+1:]
	}
	if mod != "" && mod != "important" && mod != "all" {
		return unsupported
	}
	kind := exactBlock
	switch {
	case strings.HasPrefix(body, "||"):
		body, kind = body[2:], subBlock
		if !strings.HasSuffix(body, "^") && !strings.HasSuffix(body, "^|") {
			if strings.ContainsAny(body, "/:?=&") {
				return unsupported // Pfad einer URL
			}
		}
		body = strings.TrimSuffix(strings.TrimSuffix(body, "|"), "^")
	case strings.HasPrefix(body, "|"):
		body = strings.TrimSuffix(strings.TrimSuffix(body[1:], "|"), "^")
	case allow:
		body = strings.TrimSuffix(body, "^")
	case strings.HasSuffix(body, "^"):
		body, kind = strings.TrimSuffix(body, "^"), subBlock
	}
	if len(body) > 1 && body[0] == '.' { // .example.com meint die Domain samt Subdomains
		body, kind = body[1:], subBlock
	}
	if strings.ContainsAny(body, "/:?=&^|") {
		if isIP(body) {
			return unsupported
		}
		return unsupported
	}
	if strings.HasPrefix(body, "*.") {
		body, kind = body[2:], wildBlock
	}
	if strings.Contains(body, "*") {
		q := strings.ReplaceAll(regexp.QuoteMeta(strings.ToLower(body)), `\*`, `.*`)
		if len(strings.Trim(body, "*.")) < 3 {
			return invalid
		}
		pre := "^"
		if kind != exactBlock {
			pre = `(^|\.)`
		}
		if !regex(pre+q+"$", allow) {
			return unsupported
		}
		return ok
	}
	n := normal(body)
	if n == "" || systemNames[n] {
		return invalid
	}
	if isIP(n) {
		return unsupported // IP-Listen gehören nicht in einen DNS-Filter
	}
	if allow {
		kind += exactAllow
	}
	emit(n, kind)
	return ok
}

var matrixTypes = map[string]bool{"*": true, "cookie": true, "css": true, "doc": true, "fetch": true, "frame": true, "image": true, "media": true, "other": true, "plugin": true, "script": true, "xhr": true}

// matrix liest eine uMatrix-Regel: Quelle Ziel Art allow|block. Im DNS ist nur das Ziel bekannt. Eine Whitelist erlaubt es darum ganz;
// eine Blacklist sperrt es nur, wenn die Regel für jede Seite und jede Art gilt.
func matrix(s string, white bool) (domain string, r parsed, is bool) {
	s = strings.TrimSpace(s)
	if !strings.HasSuffix(s, " allow") && !strings.HasSuffix(s, " block") {
		return
	}
	f := strings.Fields(s)
	if len(f) != 4 || !matrixTypes[f[2]] || f[0] != "*" && normal(f[0]) == "" {
		return
	}
	allow := f[3] == "allow"
	n := normal(f[1])
	if n == "" || isIP(n) || n == "1st-party" || systemNames[n] || allow != white || !allow && (f[0] != "*" || f[2] != "*") {
		return "", unsupported, true
	}
	return n, ok, true
}

// load liest eine Liste ein; idx ist ihr Bit.
func (f *Filter) load(l List, r io.Reader) error {
	idx := len(f.lists)
	f.lists = append(f.lists, l)
	st := listStat{}
	if !l.Classify || l.Allow {
		f.block = f.block.or(oneList(idx))
	}
	if l.Allow {
		f.white = f.white.or(oneList(idx))
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	nre := 0
	for sc.Scan() {
		st.Lines++
		found := 0
		add := func(d string, k int) {
			if l.Allow && k < exactAllow {
				k += exactAllow
			}
			found++
			if f.t.add(d, k, idx) {
				st.Used++
			} else {
				st.Repeated++
			}
		}
		d, r, is := matrix(sc.Text(), l.Allow)
		if !is {
			r = parseLine(sc.Text(), add, func(src string, allow bool) bool {
				if nre >= 500 || len(src) > 500 {
					return false
				}
				re, err := regexp.Compile(src)
				if err != nil {
					return false
				}
				nre++
				f.regex = append(f.regex, listRegex{re, src, idx, allow || l.Allow})
				st.Used++
				return true
			})
		} else if r == ok {
			add(d, subBlock)
		}
		if r != skip {
			st.Rules += max(found, 1) // eine Hosts-Zeile kann mehrere Namen nennen
		}
		switch r {
		case invalid:
			st.Invalid++
		case unsupported:
			st.Unsupported++
		}
	}
	f.stats = append(f.stats, st)
	return sc.Err()
}

// finish zählt über alle Listen hinweg; danach ist der Filter fertig.
func (f *Filter) finish() {
	f.Count = 0
	per := make([]int, len(f.t.sets))
	for i := range f.t.ents {
		per[f.t.ents[i].set]++
	}
	for id, n := range per {
		if n == 0 {
			continue
		}
		for k, m := range f.t.sets[id] {
			b := m.and(f.block)
			if k <= wildBlock && b.any() {
				f.Count += n
				f.stats[b.first()].Share += n
			}
			if b.size() == 1 {
				f.stats[b.first()].Unique += n
			}
		}
	}
	for _, r := range f.regex {
		if f.block.has(r.list) {
			f.stats[r.list].Unique++
			if !r.allow {
				f.Count++
				f.stats[r.list].Share++
			}
		}
	}
	f.t.ids = nil
	f.t.blob = append(make([]byte, 0, len(f.t.blob)), f.t.blob...)
	f.t.ents = append(make([]entry, 0, len(f.t.ents)), f.t.ents...)
}

// withRules übernimmt die Listen und setzt eigene Regeln neu; teure Arbeit fällt nicht noch einmal an.
func (f *Filter) withRules(rules []Rule, hits func(id string) *atomic.Int64) *Filter {
	n := *f
	n.user = [2]map[string]*userRule{{}, {}}
	n.userRe = nil
	for i := range rules {
		r := rules[i]
		if !r.On {
			continue
		}
		u := &userRule{r: &r, hits: hits(r.ID)}
		if r.Kind == "regex" {
			re, err := regexp.Compile(r.Domain)
			if err != nil {
				continue
			}
			u.re = re
			n.userRe = append(n.userRe, u)
			continue
		}
		k := 1
		if r.Allow {
			k = 0
		}
		n.user[k][r.Kind+":"+r.Domain] = u
	}
	return &n
}
func (u *userRule) live(now int64) bool { return u != nil && (u.r.Until == 0 || u.r.Until > now) }
func (f *Filter) own(name string, now int64) *userRule {
	for k := range f.user { // erst Whitelist, dann Blacklist
		if u := f.user[k]["exact:"+name]; u.live(now) {
			return u
		}
		for s, first := name, true; ; first = false {
			if u := f.user[k]["sub:"+s]; u.live(now) {
				return u
			}
			if !first {
				if u := f.user[k]["wild:"+s]; u.live(now) {
					return u
				}
			}
			i := strings.IndexByte(s, '.')
			if i < 0 {
				break
			}
			s = s[i+1:]
		}
		for _, u := range f.userRe {
			if u.r.Allow == (k == 0) && u.live(now) && u.re.MatchString(name) {
				return u
			}
		}
	}
	return nil
}

// Check entscheidet über einen normalisierten Namen.
func (f *Filter) Check(name string, now time.Time) Verdict {
	if u := f.own(name, now.UnixMilli()); u != nil {
		v := Verdict{Reason: "user-block", Blocked: true, Rule: u.r.Domain, RuleID: u.r.ID, Cat: "other"}
		if u.r.Allow {
			v = Verdict{Reason: "user-allow", Rule: u.r.Domain, RuleID: u.r.ID}
		} else if m, _, _, rule, by := f.lookup(name); by.meets(f.white) { // Whitelist schlägt Blacklist
			v = Verdict{Reason: "list-allow", Rule: rule, List: f.lists[by.first()].ID}
		} else if m.any() {
			v.Cat = f.category(m)
		}
		return v
	}
	all, block, rule, allow, by := f.lookup(name)
	if allow != "" {
		return Verdict{Reason: "list-allow", Rule: allow, List: f.lists[by.first()].ID}
	}
	if !block.any() {
		return Verdict{}
	}
	return Verdict{Blocked: true, Reason: "list", Rule: rule, List: f.lists[block.first()].ID, Cat: f.category(all)}
}
func (f *Filter) category(m listSet) string {
	best := len(categories) - 1
	for i := range f.lists {
		if m.has(i) {
			best = min(best, catIndex(f.lists[i].Category))
		}
	}
	return categories[best]
}
func (f *Filter) lookup(name string) (all, block listSet, rule, allow string, by listSet) {
	for s, first := name, true; ; first = false {
		if _, e := f.t.slot(s); e != nil {
			m := &f.t.sets[e.set]
			b, a := m[subBlock], m[subAllow]
			if f.text != nil && len(f.text.off) > 0 {
				if f.text.off[offKey(1, false, s)] {
					b = listSet{}
				}
				if f.text.off[offKey(1, true, s)] {
					a = listSet{}
				}
			}
			if first {
				if f.text == nil || !f.text.off[offKey(0, false, s)] {
					b = b.or(m[exactBlock])
				}
				if f.text == nil || !f.text.off[offKey(0, true, s)] {
					a = a.or(m[exactAllow])
				}
			} else {
				b = b.or(m[wildBlock])
				a = a.or(m[wildAllow])
			}
			if a.meets(f.white) {
				a = a.and(f.white)
			}
			if a = a.and(f.block); a.any() && (!by.meets(f.white) || a.meets(f.white)) {
				by = a
				allow = "@@||" + s + "^"
			}
			all = all.or(b)
			if b = b.and(f.block); b.any() && !block.any() {
				block, rule = b, s
				if !first || m[subBlock].meets(f.block) {
					rule = "||" + s + "^"
				}
			}
		}
		i := strings.IndexByte(s, '.')
		if i < 0 {
			break
		}
		s = s[i+1:]
	}
	for i := range f.regex {
		r := &f.regex[i]
		on := f.block.has(r.list)
		if !r.allow && block.any() || r.allow && !on || f.text != nil && f.text.off[offKey(2, r.allow, r.src)] {
			continue
		}
		if r.re.MatchString(name) {
			if r.allow {
				if by.meets(f.white) {
					continue
				}
				allow, by = "@@/"+r.src+"/", oneList(r.list)
				continue
			}
			all = all.or(oneList(r.list))
			if on {
				block, rule = oneList(r.list), "/"+r.src+"/"
			}
		}
	}
	return
}
