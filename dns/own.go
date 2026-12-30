package main

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Eigene Regeln: ein Text, eine Regel je Zeile, in der Schreibweise der AdGuard-DNS-Filter.
// Rang: @@ mit $important, Sperre mit $important, @@, Whitelist-Listen, Sperre, Sperrlisten.
const maxOwn = 1 << 20 // Bytes

// Ask ist, was eine Regel über die Anfrage wissen kann.
type Ask struct {
	Name string
	Type uint16
	From netip.Addr
}

func askOf(name string, typ uint16, client string) Ask {
	a, err := netip.ParseAddr(client)
	if err != nil {
		a = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	}
	return Ask{name, typ, a.Unmap().WithZone("")}
}

// Problem ist eine Zeile ohne Wirkung. Why: rule, domain, regex, modifier.
type Problem struct {
	Line   int    `json:"line"`
	Why    string `json:"why"`
	Detail string `json:"detail,omitempty"`
}
type ownRule struct {
	text      string
	allow     bool
	important bool
	host      bool // aus einer Hosts-Zeile
	re        *regexp.Regexp
	types     []uint16
	notTypes  []uint16
	deny      []string
	from      []netip.Prefix
	notFrom   []netip.Prefix
	rewrite   bool
	value     string // Wortlaut nach dnsrewrite=
	rcode     int
	rr        string // Art und Wert, leer: leere Antwort
	typ       uint16
}
type Own struct {
	exact, sub map[string][]*ownRule
	re         []*ownRule
	off        map[string]bool // mit $badfilter abgeschaltete Regeln der Listen
	Rules      int
	Bad        []Problem
}

type ownFail struct{ why, detail string }

func (e *ownFail) Error() string { return e.why + " " + e.detail }

// splitMods trennt an sep, aber nicht an \sep.
func splitMods(s string, sep byte) []string {
	var r []string
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] == sep {
			i++
			b.WriteByte(sep)
			continue
		}
		if s[i] == sep {
			r = append(r, b.String())
			b.Reset()
			continue
		}
		b.WriteByte(s[i])
	}
	return append(r, b.String())
}

func parseOwn(text string) *Own {
	o := &Own{exact: map[string][]*ownRule{}, sub: map[string][]*ownRule{}, off: map[string]bool{}, Bad: []Problem{}}
	type found struct {
		r    *ownRule
		kind int // 0 genau, 1 mit Subdomains, 2 Ausdruck
		name string
	}
	var all []found
	dead := map[string]bool{}
	for i, line := range strings.Split(text, "\n") {
		s := strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
		if s == "" || s[0] == '!' || s[0] == '#' {
			continue
		}
		bad := func(e *ownFail) { o.Bad = append(o.Bad, Problem{i + 1, e.why, e.detail}) }
		if s[0] != '/' && !strings.HasPrefix(s, "@@/") {
			if k := strings.IndexAny(s, " \t"); k > 0 && isIP(s[:k]) {
				names, e := hosts(s)
				if e != nil {
					bad(e)
					continue
				}
				kind := 0
				if s[:k] == "0.0.0.0" || s[:k] == "127.0.0.1" {
					kind = 1
				}
				for n, r := range names {
					all = append(all, found{r, kind, n})
				}
				o.Rules++
				continue
			}
			if k := strings.Index(s, " #"); k > 0 {
				s = strings.TrimSpace(s[:k])
			}
		}
		r, kind, name, off, e := parseOwnLine(s)
		if e != nil {
			bad(e)
			continue
		}
		o.Rules++
		if off != "" {
			dead[off] = true
			continue
		}
		all = append(all, found{r, kind, name})
	}
	seen := map[string]bool{}
	for _, f := range all {
		if !f.r.host && (dead[f.r.text] || seen[f.r.text]) {
			continue
		}
		seen[f.r.text] = true
		switch f.kind {
		case 0:
			o.exact[f.name] = append(o.exact[f.name], f.r)
		case 1:
			o.sub[f.name] = append(o.sub[f.name], f.r)
		default:
			o.re = append(o.re, f.r)
		}
	}
	for k := range dead { // auch Regeln aus den Listen; dort zählt die Domain, nicht der Wortlaut
		if r, kind, name, _, e := parseOwnLine(k); e == nil && !r.rewrite && len(r.types)+len(r.notTypes)+len(r.deny)+len(r.from)+len(r.notFrom) == 0 {
			if kind == 2 {
				name = strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(k, "@@"), "$important"), "/")
				name = strings.TrimPrefix(name, "/")
			}
			o.off[offKey(kind, r.allow, name)] = true
		}
	}
	return o
}
func offKey(kind int, allow bool, name string) string {
	k := string(rune('0' + kind))
	if allow {
		k += "@"
	}
	return k + name
}

// hosts liest „Adresse Name [Name …]“. 0.0.0.0 und :: sperren, jede andere Adresse ist die Antwort.
func hosts(s string) (map[string]*ownRule, *ownFail) {
	s, _, _ = strings.Cut(s, "#")
	f := strings.Fields(s)
	a, _ := netip.ParseAddr(f[0])
	if len(f) < 2 {
		return nil, &ownFail{"rule", ""}
	}
	r := map[string]*ownRule{}
	for _, h := range f[1:] {
		n := normal(h)
		if n == "" || isIP(n) {
			return nil, &ownFail{"domain", h}
		}
		x := &ownRule{text: strings.Join(f, " "), host: true}
		if !a.IsUnspecified() {
			x.setAddress(a)
		}
		r[n] = x
	}
	return r, nil
}

func (r *ownRule) setAddress(a netip.Addr) {
	a = a.Unmap().WithZone("")
	r.rewrite, r.typ, r.rr = true, dns.TypeAAAA, "AAAA "+a.String()
	if a.Is4() {
		r.typ, r.rr = dns.TypeA, "A "+a.String()
	}
}

// parseOwnLine liest eine Regel; off nennt die Regel, die ein $badfilter abschaltet.
func parseOwnLine(s string) (r *ownRule, kind int, name, off string, bad *ownFail) {
	no := func(why, d string) (*ownRule, int, string, string, *ownFail) { return nil, 0, "", "", &ownFail{why, d} }
	r = &ownRule{text: s, allow: strings.HasPrefix(s, "@@")}
	body, mod := strings.TrimSpace(strings.TrimPrefix(s, "@@")), ""
	isRe := len(body) > 1 && body[0] == '/'
	if isRe {
		if body[len(body)-1] != '/' {
			i := strings.LastIndex(body, "/$")
			if i < 1 {
				return no("regex", body)
			}
			body, mod = body[:i+1], body[i+2:]
		}
	} else if i := strings.IndexByte(body, '$'); i >= 0 {
		body, mod = strings.TrimSpace(body[:i]), body[i+1:]
		if mod == "" {
			return no("rule", "")
		}
	}
	if mod != "" {
		var rest []string
		dead := false
		for _, m := range splitMods(mod, ',') {
			m = strings.TrimSpace(m)
			if m == "badfilter" {
				dead = true
				continue
			}
			rest = append(rest, m)
			if e := r.modifier(m); e != nil {
				return nil, 0, "", "", e
			}
		}
		if dead {
			off = s[:strings.LastIndex(s, "$"+mod)]
			if len(rest) > 0 {
				off += "$" + strings.Join(rest, ",")
			}
		}
	}
	if isRe {
		src := body[1 : len(body)-1]
		if src == "" || len(src) > 1000 {
			return no("regex", src)
		}
		re, err := regexp.Compile("(?i)" + src)
		if err != nil {
			return no("regex", src)
		}
		r.re = re
		r.important = r.important || r.allow // so beschreibt es AdGuard für Ausnahmen mit Ausdruck
		return r, 2, "", off, nil
	}
	pat := body
	left, right := "^", "$"
	switch {
	case strings.HasPrefix(body, "||"):
		body, left, kind = body[2:], `(^|\.)`, 1
	case strings.HasPrefix(body, "|"):
		body, right, kind = body[1:], "", 2
	}
	if t := strings.TrimSuffix(strings.TrimSuffix(body, "|"), "^"); t != body { // Ende des Namens
		body, right = t, "$"
		if kind == 0 {
			left, kind = "", 2
		} else if kind == 2 {
			kind = 0 // |name| meint genau diesen Namen
		}
	}
	body = strings.TrimSpace(body)
	if kind != 2 && !strings.Contains(body, "*") {
		n := normal(body)
		if n == "" || isIP(n) {
			return no("domain", pat)
		}
		return r, kind, n, off, nil
	}
	body = strings.ToLower(strings.TrimSuffix(body, "."))
	if body == "" || strings.IndexFunc(body, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("-_.*", c))
	}) >= 0 {
		return no("domain", pat)
	}
	r.re = regexp.MustCompile(left + strings.ReplaceAll(regexp.QuoteMeta(body), `\*`, `.*`) + right)
	return r, 2, "", off, nil
}

func (r *ownRule) modifier(m string) *ownFail {
	k, v, has := strings.Cut(m, "=")
	bad := &ownFail{"modifier", m}
	switch k {
	case "important":
		r.important = true
		if has {
			return bad
		}
	case "denyallow":
		for _, d := range splitMods(v, '|') {
			n := normal(d)
			if n == "" {
				return bad
			}
			r.deny = append(r.deny, n)
		}
	case "dnstype":
		for _, x := range splitMods(v, '|') {
			n, not := strings.CutPrefix(strings.TrimSpace(x), "~")
			t, ok := dns.StringToType[strings.ToUpper(n)]
			if !ok {
				return bad
			}
			if not {
				r.notTypes = append(r.notTypes, t)
			} else {
				r.types = append(r.types, t)
			}
		}
	case "client": // nur Adressen und Netze; Gerätenamen kennt der Dienst nicht
		for _, x := range splitMods(v, '|') {
			n, not := strings.CutPrefix(strings.TrimSpace(x), "~")
			p, err := netip.ParsePrefix(strings.Trim(n, `'"`))
			if err != nil {
				a, e := netip.ParseAddr(strings.Trim(n, `'"`))
				if e != nil {
					return bad
				}
				p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
			}
			if not {
				r.notFrom = append(r.notFrom, p)
			} else {
				r.from = append(r.from, p)
			}
		}
	case "dnsrewrite":
		r.rewrite, r.value = true, v
		if v == "" {
			if !r.allow {
				return bad
			}
			return nil
		}
		if !r.parseRewrite(v) {
			return bad
		}
	default:
		return bad
	}
	return nil
}

// parseRewrite liest die kurze Form (Adresse, Name, Antwortcode) und die lange (Code;Art;Wert).
func (r *ownRule) parseRewrite(v string) bool {
	f := strings.SplitN(v, ";", 3)
	if len(f) == 1 {
		if a, err := netip.ParseAddr(v); err == nil {
			r.setAddress(a)
			return true
		}
		if c, ok := dns.StringToRcode[v]; ok {
			r.rcode = c
			return true
		}
		n := normal(v)
		r.typ, r.rr = dns.TypeCNAME, n
		last := n[strings.LastIndexByte(n, '.')+1:]
		return n != "" && strings.Trim(last, "0123456789") != "" // „1.2.3“ ist eine vertippte Adresse, kein Name
	}
	c, ok := dns.StringToRcode[strings.ToUpper(f[0])]
	if !ok || len(f) != 3 {
		return false
	}
	r.rcode = c
	if c != dns.RcodeSuccess || f[1] == "" {
		return f[1] == "" && f[2] == "" || c != dns.RcodeSuccess
	}
	t, ok := dns.StringToType[strings.ToUpper(f[1])]
	if !ok || f[2] == "" {
		return false
	}
	r.typ = t
	switch t {
	case dns.TypeCNAME:
		r.rr = normal(f[2])
		return r.rr != ""
	case dns.TypeA, dns.TypeAAAA:
		a, err := netip.ParseAddr(f[2])
		if err != nil || a.Is4() != (t == dns.TypeA) {
			return false
		}
		r.setAddress(a)
		return true
	case dns.TypeTXT:
		if len(f[2]) > 255 {
			return false
		}
		return true
	case dns.TypePTR, dns.TypeMX, dns.TypeSRV, dns.TypeHTTPS, dns.TypeSVCB:
		r.rr = strings.ToUpper(f[1]) + " " + f[2]
		return !strings.ContainsAny(f[2], "\r\n()") && r.record("x.") != nil
	}
	return false
}
func (r *ownRule) record(name string) dns.RR {
	if r.typ == dns.TypeTXT {
		_, v, _ := strings.Cut(r.value, ";")
		_, v, _ = strings.Cut(v, ";")
		return &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}, Txt: []string{v}}
	}
	x, err := dns.NewRR("x. 300 IN " + r.rr)
	if err != nil || x == nil {
		return nil
	}
	x.Header().Name = name
	return x
}

func (r *ownRule) fits(q Ask) bool {
	if len(r.types) > 0 {
		if !slices.Contains(r.types, q.Type) {
			return false
		}
	} else if slices.Contains(r.notTypes, q.Type) {
		return false
	}
	in := func(l []netip.Prefix) bool {
		return slices.ContainsFunc(l, func(p netip.Prefix) bool { return p.Contains(q.From) })
	}
	if len(r.from) > 0 && !in(r.from) || in(r.notFrom) {
		return false
	}
	for _, d := range r.deny {
		if under(q.Name, d) {
			return false
		}
	}
	return true
}

// each nennt alle passenden Regeln.
func (o *Own) each(q Ask, f func(r *ownRule)) {
	if o == nil {
		return
	}
	for _, r := range o.exact[q.Name] {
		if r.fits(q) {
			f(r)
		}
	}
	if len(o.sub) > 0 {
		for s := q.Name; ; {
			for _, r := range o.sub[s] {
				if r.fits(q) {
					f(r)
				}
			}
			i := strings.IndexByte(s, '.')
			if i < 0 {
				break
			}
			s = s[i+1:]
		}
	}
	for _, r := range o.re {
		if r.re.MatchString(q.Name) && r.fits(q) {
			f(r)
		}
	}
}

// pick nennt die stärkste Regel, die sperrt oder erlaubt.
func (o *Own) pick(q Ask) *ownRule {
	var best *ownRule
	rank := 0
	o.each(q, func(r *ownRule) {
		if r.rewrite {
			return
		}
		n := 1
		if r.important {
			n += 2
		}
		if r.allow {
			n++
		}
		if n > rank {
			best, rank = r, n
		}
	})
	return best
}

// answer nennt eine selbst festgelegte Antwort: fertige Nachricht oder Ziel eines Alias, dazu die Regel.
func (o *Own) answer(q Ask, active bool) (*dns.Msg, string, string) {
	var hit []*ownRule
	var lift []string
	free, all := false, false
	o.each(q, func(r *ownRule) {
		switch {
		case r.rewrite && r.allow:
			all = all || r.value == ""
			lift = append(lift, r.value)
		case r.rewrite:
			hit = append(hit, r)
		case r.allow:
			free = true
		}
	})
	m := new(dns.Msg)
	rule := ""
	keep := hit[:0]
	for _, r := range hit {
		if r.host && free || !r.host && (all || slices.Contains(lift, r.value)) || r.typ == dns.TypeCNAME && r.rr == q.Name {
			continue
		}
		if r.typ == 0 { // Antwortcode geht vor; Fehler gelten als Sperre und ruhen mit dem Filter
			if r.rcode != dns.RcodeSuccess && !active {
				continue
			}
			m.Rcode = r.rcode
			return m, "", r.text
		}
		keep = append(keep, r)
	}
	for _, r := range keep {
		if r.typ == dns.TypeCNAME {
			return nil, r.rr, r.text
		}
	}
	for _, r := range keep {
		if rule == "" {
			rule = r.text
		}
		if r.typ == q.Type {
			if x := r.record(dns.Fqdn(q.Name)); x != nil {
				m.Answer = append(m.Answer, x)
				rule = r.text
			}
		}
	}
	if len(keep) == 0 {
		return nil, "", ""
	}
	return m, "", rule
}

// withOwn setzt die eigenen Regeln neu, ohne die Listen anzufassen.
// Ohne answers sperrt auch „127.0.0.1 Name“ wie eingestellt, statt mit dieser Adresse zu antworten.
func (f *Filter) withOwn(text string, answers bool) *Filter {
	n := *f
	n.text = nil
	if strings.TrimSpace(text) != "" {
		n.text = parseOwn(text)
		if !answers {
			for _, group := range []map[string][]*ownRule{n.text.exact, n.text.sub} {
				for _, l := range group {
					for _, r := range l {
						if r.host && (r.rr == "A 127.0.0.1" || r.rr == "AAAA ::1") {
							r.rewrite = false
						}
					}
				}
			}
		}
	}
	return &n
}

// Decide wie Check, aber mit Art und Absender der Anfrage.
func (f *Filter) Decide(q Ask, now time.Time) Verdict {
	u := f.own(q.Name, now.UnixMilli())
	if u != nil && u.r.Allow {
		return Verdict{Reason: "user-allow", Rule: u.r.Domain, RuleID: u.r.ID}
	}
	if r := f.text.pick(q); r != nil && (r.allow || r.important || u == nil) {
		if r.allow {
			return Verdict{Reason: "user-allow", Rule: r.text}
		}
		m, _, _, rule, by := f.lookup(q.Name)
		if by.meets(f.white) && !r.important { // Whitelist schlägt Blacklist
			return Verdict{Reason: "list-allow", Rule: rule, List: f.lists[by.first()].ID}
		}
		v := Verdict{Reason: "user-block", Blocked: true, Rule: r.text, Cat: "other"}
		if m.any() {
			v.Cat = f.category(m)
		}
		return v
	}
	v := f.Check(q.Name, now)
	if v.Reason == "list" { // eigene Sperren gelten weiter
		if n := wall(f.walls, q.Name); n != "" {
			return Verdict{Reason: "wall", Rule: n}
		}
	}
	return v
}

// absorb macht aus den früheren einzelnen Regeln Zeilen im Text. Befristete bleiben, sie enden von selbst.
func (c *Config) absorb() {
	keep := []Rule{}
	var add []string
	for _, r := range c.Rules {
		if r.Until != 0 {
			keep = append(keep, r)
			continue
		}
		s := r.Domain
		switch r.Kind {
		case "sub":
			s = "||" + s + "^"
		case "wild":
			s = "*." + s
		case "regex":
			s = "/" + s + "/"
		}
		if r.Allow {
			s = "@@" + s
		}
		if !r.On {
			s = "! " + s
		}
		add = append(add, s)
	}
	if len(add) == 0 {
		return
	}
	c.Rules = keep
	have := map[string]bool{}
	for _, s := range strings.Split(c.Own, "\n") {
		have[strings.TrimSpace(s)] = true
	}
	for _, s := range add {
		if have[s] {
			continue
		}
		if c.Own != "" && !strings.HasSuffix(c.Own, "\n") {
			c.Own += "\n"
		}
		c.Own += s + "\n"
	}
}
