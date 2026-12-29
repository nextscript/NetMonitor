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

const MaxLists = 60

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

type masks [kinds]uint64 // je Art: welche Listen diese Regel enthalten

type entry struct {
	off uint32
	n   uint8
	set uint16
}

// table speichert Domains platzsparend: ein Bytefeld, kurze Einträge und ein Index mit offener Adressierung.
type table struct {
	blob []byte
	ents []entry
	idx  []uint32
	sets []masks
	ids  map[masks]uint16
}

func newTable() *table {
	return &table{idx: make([]uint32, 1024), sets: []masks{{}}, ids: map[masks]uint16{{}: 0}}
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
func (t *table) intern(m masks) uint16 {
	if id, ok := t.ids[m]; ok {
		return id
	}
	if len(t.sets) >= 65535 { // praktisch unerreichbar; die Regel bleibt, nur die Quellenangabe wird ungenau
		return uint16(len(t.sets) - 1)
	}
	id := uint16(len(t.sets))
	t.sets = append(t.sets, m)
	t.ids[m] = id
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
	m := t.sets[e.set]
	if m[kind]&(1<<list) != 0 {
		return false
	}
	m[kind] |= 1 << list
	e.set = t.intern(m)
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
	block  uint64 // Listen, die gelten (sperren oder erlauben), nicht nur einordnen
	white  uint64 // davon Whitelist-Listen; sie schlagen auch die eigene Blacklist
	Count  int    // verschiedene aktive Sperrregeln
	user   [2]map[string]*userRule
	userRe []*userRule
	text   *Own // eigene Regeln als Text
}
type Verdict struct {
	Blocked bool   `json:"blocked"`
	Reason  string `json:"reason"` // "", user-allow, user-block, list, list-allow
	Rule    string `json:"rule,omitempty"`
	RuleID  string `json:"ruleId,omitempty"`
	List    string `json:"list,omitempty"`
	Cat     string `json:"cat,omitempty"`
	Via     string `json:"via,omitempty"` // gesperrt wegen dieses Alias-Ziels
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
			emit(n, exactBlock)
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
		f.block |= 1 << idx
	}
	if l.Allow {
		f.white |= 1 << idx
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
			b := m & f.block
			if k <= wildBlock && b != 0 {
				f.Count += n
			}
			if bits.OnesCount64(b) == 1 {
				f.stats[bits.TrailingZeros64(b)].Unique += n
			}
		}
	}
	for _, r := range f.regex {
		if f.block&(1<<r.list) != 0 {
			f.stats[r.list].Unique++
			if !r.allow {
				f.Count++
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
		} else if m, _, _, rule, by := f.lookup(name); by&f.white != 0 { // Whitelist schlägt Blacklist
			v = Verdict{Reason: "list-allow", Rule: rule, List: f.lists[bits.TrailingZeros64(by)].ID}
		} else if m != 0 {
			v.Cat = f.category(m)
		}
		return v
	}
	all, block, rule, allow, by := f.lookup(name)
	if allow != "" {
		return Verdict{Reason: "list-allow", Rule: allow, List: f.lists[bits.TrailingZeros64(by)].ID}
	}
	if block == 0 {
		return Verdict{}
	}
	return Verdict{Blocked: true, Reason: "list", Rule: rule, List: f.lists[bits.TrailingZeros64(block)].ID, Cat: f.category(all)}
}
func (f *Filter) category(m uint64) string {
	best := len(categories) - 1
	for ; m != 0; m &= m - 1 {
		best = min(best, catIndex(f.lists[bits.TrailingZeros64(m)].Category))
	}
	return categories[best]
}
func (f *Filter) lookup(name string) (all, block uint64, rule, allow string, by uint64) {
	for s, first := name, true; ; first = false {
		if _, e := f.t.slot(s); e != nil {
			m := &f.t.sets[e.set]
			b, a := m[subBlock], m[subAllow]
			if f.text != nil && len(f.text.off) > 0 {
				if f.text.off[offKey(1, false, s)] {
					b = 0
				}
				if f.text.off[offKey(1, true, s)] {
					a = 0
				}
			}
			if first {
				if f.text == nil || !f.text.off[offKey(0, false, s)] {
					b |= m[exactBlock]
				}
				if f.text == nil || !f.text.off[offKey(0, true, s)] {
					a |= m[exactAllow]
				}
			} else {
				b |= m[wildBlock]
				a |= m[wildAllow]
			}
			if a&f.white != 0 {
				a &= f.white
			}
			if a &= f.block; a != 0 && (by&f.white == 0 || a&f.white != 0) {
				by = a
				allow = "@@||" + s + "^"
			}
			all |= b
			if b &= f.block; b != 0 && block == 0 {
				block, rule = b, s
				if !first || m[subBlock]&f.block != 0 {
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
		on := f.block&(1<<r.list) != 0
		if !r.allow && block != 0 || r.allow && !on || f.text != nil && f.text.off[offKey(2, r.allow, r.src)] {
			continue
		}
		if r.re.MatchString(name) {
			if r.allow {
				if by&f.white != 0 {
					continue
				}
				allow, by = "@@/"+r.src+"/", 1<<r.list
				continue
			}
			all |= 1 << r.list
			if on {
				block, rule = 1<<r.list, "/"+r.src+"/"
			}
		}
	}
	return
}
