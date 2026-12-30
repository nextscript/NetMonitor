package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Namen, die nie das eigene Netz verlassen. fritz.box gehört dazu, obwohl .box auch öffentlich vergeben wird.
var localZones = []string{"local", "lan", "home", "home.arpa", "internal", "intranet", "private", "corp", "localdomain", "fritz.box", "10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa", "127.in-addr.arpa", "0.in-addr.arpa", "d.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa"}

const checkZone = "netmonitor-check.home.arpa" // kommt eine Frage danach an, benutzt Windows wirklich diesen Dienst

func under(name, zone string) bool { return name == zone || strings.HasSuffix(name, "."+zone) }
func private172(name string) bool {
	l := strings.Split(name, ".")
	if n := len(l); n >= 4 && l[n-1] == "arpa" && l[n-2] == "in-addr" && l[n-3] == "172" {
		x := l[n-4]
		return len(x) == 2 && (x >= "16" && x <= "31")
	}
	return false
}

type flight struct {
	done chan struct{}
	a    *answer
	err  error
}
type Server struct {
	cfg      atomic.Pointer[Config]
	res      *Resolvers
	cache    *Cache
	lists    *Lists
	store    *Store
	hits     *Hits
	apps     *Apps
	zones    func() []string // Zusatz: DNS-Suffixe der Adapter
	mu       sync.Mutex
	flights  map[cacheKey]*flight
	listen   []*dns.Server
	dot      []*dns.Server
	addrs    []string
	web      []*http.Server
	dotAddrs []string
	dohAddrs []string
	pre      chan cacheKey
	busy     chan struct{}
	seen     sync.Map // Prüfnamen
	rate     map[string]*bucket
	saving   func() bool // Energiesparmodus
}
type bucket struct {
	n  float64
	at time.Time
}

func newServer(c *Config, res *Resolvers, store *Store, hits *Hits) *Server {
	s := &Server{res: res, cache: newCache(c.CacheMB << 20), store: store, hits: hits, flights: map[cacheKey]*flight{}, pre: make(chan cacheKey, 64), busy: make(chan struct{}, 1000), rate: map[string]*bucket{}, zones: func() []string { return nil }, saving: func() bool { return false }}
	s.cfg.Store(c)
	return s
}

// start öffnet UDP und TCP auf jeder Adresse; gelingt eine nicht, wird alles wieder geschlossen.
func (s *Server) start(addr string, lan []netip.Prefix) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	addr = pc.LocalAddr().String()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return err
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { s.serve(w, q, lan) })
	u := &dns.Server{PacketConn: pc, Handler: h, UDPSize: 1232, MsgAcceptFunc: accept}
	t := &dns.Server{Listener: l, Handler: h, MsgAcceptFunc: accept, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: func() time.Duration { return 15 * time.Second }}
	for _, x := range []*dns.Server{u, t} {
		ready := make(chan struct{})
		x.NotifyStartedFunc = func() { close(ready) }
		go func() { _ = x.ActivateAndServe() }()
		select {
		case <-ready:
		case <-time.After(3 * time.Second):
		}
	}
	s.mu.Lock()
	s.listen = append(s.listen, u, t)
	s.addrs = append(s.addrs, addr)
	s.mu.Unlock()
	return nil
}
func accept(h dns.Header) dns.MsgAcceptAction {
	if h.Bits&(1<<15) != 0 {
		return dns.MsgIgnore // eine Antwort ist keine Frage
	}
	if op := int(h.Bits>>11) & 0xF; op != dns.OpcodeQuery {
		return dns.MsgRejectNotImplemented
	}
	if h.Qdcount != 1 || h.Ancount > 0 || h.Nscount > 0 || h.Arcount > 2 {
		return dns.MsgReject
	}
	return dns.MsgAccept
}
func (s *Server) stop() {
	s.stopEncrypted()
	s.mu.Lock()
	l := s.listen
	s.listen, s.addrs = nil, nil
	s.mu.Unlock()
	for _, x := range l {
		ctx, c := context.WithTimeout(context.Background(), time.Second)
		_ = x.ShutdownContext(ctx)
		c()
	}
}

func (s *Server) stopEncrypted() {
	s.mu.Lock()
	dot, web := s.dot, s.web
	s.dot, s.web, s.dotAddrs, s.dohAddrs = nil, nil, nil, nil
	s.mu.Unlock()
	for _, x := range dot {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = x.ShutdownContext(ctx)
		cancel()
	}
	for _, x := range web {
		_ = x.Close()
	}
}
func (s *Server) listening() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.addrs...)
}

func (s *Server) encryptedListening() ([]string, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.dotAddrs...), append([]string{}, s.dohAddrs...)
}

// allowedClient: ohne LAN-Modus nur dieser PC, sonst zusätzlich das gewählte Netz, mit Begrenzung je Gerät.
func (s *Server) allowedClient(a netip.Addr, lan []netip.Prefix, now time.Time) bool {
	a = a.Unmap()
	if a.IsLoopback() {
		return true
	}
	ok := false
	for _, p := range lan {
		ok = ok || p.Contains(a.WithZone(""))
	}
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.rate) > 2000 {
		clear(s.rate)
	}
	rate := float64(s.cfg.Load().Rate)
	if rate == 0 {
		return true
	}
	burst := rate * 10 / 3 // kurze Spitzen beim Öffnen einer Seite sind normal
	b := s.rate[a.String()]
	if b == nil {
		b = &bucket{n: burst, at: now}
		s.rate[a.String()] = b
	}
	b.n = min(burst, b.n+now.Sub(b.at).Seconds()*rate)
	b.at = now
	if b.n < 1 {
		return false
	}
	b.n--
	return true
}

type asked struct {
	name   string
	typ    uint16
	do, cd bool
}

func (s *Server) serve(w dns.ResponseWriter, q *dns.Msg, lan []netip.Prefix) {
	now := time.Now()
	ap, err := netip.ParseAddrPort(w.RemoteAddr().String())
	if err != nil || !s.allowedClient(ap.Addr(), lan, now) {
		return // keine Antwort an Fremde
	}
	select {
	case s.busy <- struct{}{}:
		defer func() { <-s.busy }()
	default:
		return
	}
	_, udp := w.RemoteAddr().(*net.UDPAddr)
	e := &Entry{T: now.UnixMilli()}
	var attribution func(bool)
	if ap.Addr().Unmap().IsLoopback() && s.apps != nil && s.cfg.Load().Apps {
		attribution = s.apps.capture(s.store, e, ap, udp)
	}
	if !ap.Addr().Unmap().IsLoopback() {
		e.Client = ap.Addr().Unmap().String()
	}
	base := context.Background()
	if caller, ok := w.(interface{ Context() context.Context }); ok {
		base = caller.Context()
	}
	ctx, stop := context.WithTimeout(base, max(8*time.Second, 2*s.cfg.Load().wait()+time.Second))
	defer stop()
	r, note := s.reply(ctx, q, e, now)
	size := 512
	if o := q.IsEdns0(); o != nil {
		size = min(max(int(o.UDPSize()), 512), 1232)
		var ede []dns.EDNS0
		if x := r.IsEdns0(); x != nil {
			for _, y := range x.Option {
				if y.Option() == dns.EDNS0EDE {
					ede = append(ede, y)
				}
			}
		}
		dropOpt(r)
		r.SetEdns0(1232, o.Do())
		if len(ede) > 0 {
			r.IsEdns0().Option = ede
		}
		if o.Version() != 0 {
			r.Rcode = dns.RcodeBadVers
		}
	} else {
		dropOpt(r)
	}
	r.Compress = true
	if udp {
		r.Truncate(size)
	}
	_ = w.WriteMsg(r)
	if note.count {
		e.Ms = float64(time.Since(now).Nanoseconds()) / 1e6
		e.LocalMs = e.Ms
		if note.up > 0 {
			e.Ms = note.up
		}
		s.store.add(e, now, note.cachable, note.pre)
	}
	if attribution != nil {
		attribution(note.count)
	}
}
func dropOpt(m *dns.Msg) {
	for i := len(m.Extra) - 1; i >= 0; i-- {
		if m.Extra[i].Header().Rrtype == dns.TypeOPT {
			m.Extra = append(m.Extra[:i], m.Extra[i+1:]...)
		}
	}
}

type note struct {
	count    bool
	cachable bool
	pre      bool
	up       float64
}

func (s *Server) reply(ctx context.Context, q *dns.Msg, e *Entry, now time.Time) (*dns.Msg, note) {
	n := note{count: true}
	c := s.cfg.Load()
	qq := q.Question[0]
	name := strings.ToLower(strings.TrimSuffix(qq.Name, "."))
	e.Name, e.Type = name, dns.Type(qq.Qtype).String()
	if name == "" {
		e.Name = "."
	}
	done := func(m *dns.Msg, result string) (*dns.Msg, note) {
		m.Id = q.Id
		m.Response, m.RecursionDesired, m.RecursionAvailable = true, q.RecursionDesired, true
		m.Question = q.Question // Groß- und Kleinschreibung der Frage bleibt
		m.CheckingDisabled = q.CheckingDisabled
		m.AuthenticatedData = false // keine lokale DNSSEC-Validierung; das AD-Bit eines fremden Resolvers ist kein Nachweis
		e.Result, e.Rcode = result, dns.RcodeToString[m.Rcode]
		return m, n
	}
	if qq.Qclass != dns.ClassINET {
		return done(empty(q, dns.RcodeNotImplemented), "local")
	}
	switch qq.Qtype {
	case dns.TypeAXFR, dns.TypeIXFR:
		return done(empty(q, dns.RcodeRefused), "local")
	case dns.TypeANY: // RFC 8482
		m := empty(q, dns.RcodeSuccess)
		m.Ns = nil
		m.Answer = []dns.RR{&dns.HINFO{Hdr: dns.RR_Header{Name: qq.Name, Rrtype: dns.TypeHINFO, Class: dns.ClassINET, Ttl: 3600}, Cpu: "RFC8482"}}
		return done(m, "local")
	}
	if under(name, checkZone) {
		s.seen.Store(name, now)
		n.count = false
		return done(address(q, "127.0.0.1", 1), "local")
	}
	if m := special(q, name); m != nil {
		return done(m, "local")
	}
	do := false
	if o := q.IsEdns0(); o != nil {
		do = o.Do()
	}
	a := asked{name, qq.Qtype, do, q.CheckingDisabled}
	active := c.Filter && !c.paused(now)
	if active && !s.lists.ready.Load() {
		return done(empty(q, dns.RcodeServerFailure), "filter-unavailable")
	}
	if v, ok := strict(c, name, active, func() Verdict { return s.lists.cur.Load().Decide(askOf(name, qq.Qtype, e.Client), now) }); ok { // muss „gibt es nicht“ sein, eine leere Adresse genügt Firefox nicht
		n.count = name != canary
		e.Rule, e.Reason, e.Cat = v.Rule, v.Reason, v.Cat
		return done(empty(q, dns.RcodeNameError), "blocked")
	}
	var prefix []dns.RR
	// eigene Antworten: gelten bewusst vor allen Filtern; das Ziel eines Alias wird aber geprüft
	seen := map[string]bool{}
	f := s.lists.cur.Load()
	for range 8 {
		rw, cname, rule := rewrite(c, f, askOf(a.name, a.typ, e.Client), active)
		if rw == nil && cname == "" {
			break
		}
		if e.Rule == "" {
			e.Rule = rule
		}
		e.Reason = "rewrite"
		if rw != nil {
			rw.Answer = append(prefix, rw.Answer...)
			return done(finishRewrite(q, rw), "rewrite")
		}
		if seen[cname] {
			return done(empty(q, dns.RcodeServerFailure), "failure")
		}
		seen[cname] = true
		prefix = append(prefix, &dns.CNAME{Hdr: dns.RR_Header{Name: dns.Fqdn(a.name), Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: dns.Fqdn(cname)})
		if a.typ == dns.TypeCNAME {
			m := empty(q, dns.RcodeSuccess)
			m.Ns, m.Answer = nil, prefix
			return done(m, "rewrite")
		}
		a.name = cname
	}
	if len(prefix) == 0 {
		if servers, ok := s.localServers(c, a.name); ok {
			if len(servers) == 0 {
				return done(empty(q, dns.RcodeNameError), "local")
			}
			m, err := s.res.router.x.(*routerUp).ask(ctx, s.outgoing(a), servers)
			e.Up = "local"
			if err != nil {
				return done(empty(q, dns.RcodeServerFailure), "failure")
			}
			m.AuthenticatedData = false
			return done(m, "local")
		}
	}
	allowed := false
	if active {
		v := f.Decide(askOf(a.name, a.typ, e.Client), now)
		allowed = v.Reason == "user-allow" || v.Reason == "list-allow" || v.Reason == "wall"
		if v.Reason == "user-allow" {
			e.Reason, e.Rule, e.RuleID = v.Reason, v.Rule, v.RuleID
			if v.RuleID != "" {
				s.hits.of(v.RuleID).Add(1)
			}
		} else if v.Reason == "wall" {
			e.Reason, e.Rule = v.Reason, v.Rule
		}
		if v.Blocked {
			s.note(e, v)
			return done(blocked(q, c), "blocked")
		}
	}
	n.cachable = true
	m, how, err := s.lookup(ctx, c, a, now, e, &n)
	if s.cfg.Load() != c || s.lists.cur.Load() != f {
		n.cachable, n.up = false, 0
		return done(empty(q, dns.RcodeServerFailure), "filter-changed")
	}
	if err != nil {
		n.cachable = true
		result := "failure"
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "timeout") {
			result = "timeout"
		}
		x := empty(q, dns.RcodeServerFailure)
		x.Ns = nil
		return done(x, result)
	}
	if e.Client != "" && len(prefix) == 0 && !s.rebindingException(c, a.name) && rebindingAnswer(m) {
		n.cachable, n.up = false, 0
		e.Reason = "rebinding"
		return done(empty(q, dns.RcodeServerFailure), "blocked")
	}
	if active && !allowed { // Alias-Ketten: Werbeserver verstecken sich gern hinter eigenen Subdomains
		if v := s.chain(f, m, e.Client, now); v.Blocked {
			s.note(e, v)
			n.cachable, n.up = false, 0
			return done(blocked(q, c), "blocked")
		}
	}
	if len(prefix) > 0 {
		m.Answer = append(prefix, m.Answer...)
		m.AuthenticatedData = false
		how = "rewrite"
	}
	return done(m, how)
}

func (s *Server) rebindingException(c *Config, name string) bool {
	for _, z := range c.Zones {
		if under(name, z.Domain) {
			return true
		}
	}
	for _, z := range localZones {
		if under(name, z) {
			return true
		}
	}
	for _, z := range s.zones() {
		if under(name, z) {
			return true
		}
	}
	return false
}

// Rebinding can hide a private destination behind a public name, a CNAME, or
// an SVCB/HTTPS address hint. This check is applied to LAN answers including
// cache hits, so a response cached by another client cannot bypass it.
func rebindingAnswer(m *dns.Msg) bool {
	if m == nil {
		return false
	}
	unsafeIP := func(ip net.IP) bool {
		a, ok := netip.AddrFromSlice(ip)
		return !ok || !public(a)
	}
	unsafeName := func(name string) bool {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		for _, z := range localZones {
			if under(name, z) {
				return true
			}
		}
		return false
	}
	for _, rr := range m.Answer {
		switch x := rr.(type) {
		case *dns.A:
			if unsafeIP(x.A) {
				return true
			}
		case *dns.AAAA:
			if unsafeIP(x.AAAA) {
				return true
			}
		case *dns.CNAME:
			if unsafeName(x.Target) {
				return true
			}
		case *dns.HTTPS:
			if unsafeName(x.Target) || rebindingHints(x.Value, unsafeIP) {
				return true
			}
		case *dns.SVCB:
			if unsafeName(x.Target) || rebindingHints(x.Value, unsafeIP) {
				return true
			}
		}
	}
	return false
}

func rebindingHints(values []dns.SVCBKeyValue, unsafeIP func(net.IP) bool) bool {
	for _, v := range values {
		switch x := v.(type) {
		case *dns.SVCBIPv4Hint:
			for _, ip := range x.Hint {
				if unsafeIP(ip) {
					return true
				}
			}
		case *dns.SVCBIPv6Hint:
			for _, ip := range x.Hint {
				if unsafeIP(ip) {
					return true
				}
			}
		}
	}
	return false
}

func (s *Server) note(e *Entry, v Verdict) {
	e.Reason, e.Rule, e.RuleID, e.List, e.Cat, e.Via = v.Reason, v.Rule, v.RuleID, v.List, v.Cat, v.Via
	if v.RuleID != "" {
		s.hits.of(v.RuleID).Add(1)
	}
}

// chain prüft die Ziele von CNAME, HTTPS und SVCB in der Antwort.
func (s *Server) chain(f *Filter, m *dns.Msg, client string, now time.Time) Verdict {
	n := 0
	for _, r := range m.Answer {
		t := ""
		switch x := r.(type) {
		case *dns.CNAME:
			t = x.Target
		case *dns.HTTPS:
			t = x.Target
		case *dns.SVCB:
			t = x.Target
		}
		t = strings.ToLower(strings.TrimSuffix(t, "."))
		if t == "" {
			continue
		}
		if n++; n > 16 {
			break
		}
		v := f.Decide(askOf(t, r.Header().Rrtype, client), now)
		if v.Reason == "user-allow" {
			return Verdict{}
		}
		if v.Blocked {
			v.Via = t
			return v
		}
	}
	return Verdict{}
}
func empty(q *dns.Msg, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(q, rcode)
	if rcode == dns.RcodeSuccess || rcode == dns.RcodeNameError { // kurz haltbar, damit eine Freigabe schnell wirkt
		m.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 10}, Ns: "netmonitor.invalid.", Mbox: "netmonitor.invalid.", Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 10}}
	}
	return m
}
func address(q *dns.Msg, ip string, ttl uint32) *dns.Msg {
	m := empty(q, dns.RcodeSuccess)
	a := netip.MustParseAddr(ip)
	h := dns.RR_Header{Name: q.Question[0].Name, Rrtype: q.Question[0].Qtype, Class: dns.ClassINET, Ttl: ttl}
	if a.Is4() && h.Rrtype == dns.TypeA {
		m.Ns, m.Answer = nil, []dns.RR{&dns.A{Hdr: h, A: net.IP(a.AsSlice())}}
	} else if a.Is6() && h.Rrtype == dns.TypeAAAA {
		m.Ns, m.Answer = nil, []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.IP(a.AsSlice())}}
	}
	return m
}
func blocked(q *dns.Msg, c *Config) *dns.Msg {
	var m *dns.Msg
	v4, v6 := "0.0.0.0", "::"
	if c.BlockMode == "custom" && c.BlockV4+c.BlockV6 != "" {
		v4, v6 = c.BlockV4, c.BlockV6
	}
	switch c.BlockMode {
	case "refused":
		m = empty(q, dns.RcodeRefused)
	case "nxdomain":
		m = empty(q, dns.RcodeNameError)
	default:
		ip := v4
		if q.Question[0].Qtype == dns.TypeAAAA {
			ip = v6
		}
		if m = empty(q, dns.RcodeSuccess); ip != "" {
			m = address(q, ip, c.BlockTTL)
		}
	}
	for _, r := range m.Ns {
		if s, ok := r.(*dns.SOA); ok {
			s.Hdr.Ttl, s.Minttl = c.BlockTTL, c.BlockTTL
		}
	}
	m.SetEdns0(1232, false)
	m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeFiltered}}
	return m
}

// special beantwortet Namen, die laut RFC 6761 und 7686 nie ins DNS gehören.
func special(q *dns.Msg, name string) *dns.Msg {
	switch {
	case under(name, "localhost"):
		if q.Question[0].Qtype == dns.TypeAAAA {
			return address(q, "::1", 60)
		}
		return address(q, "127.0.0.1", 60)
	case under(name, "onion"), under(name, "invalid"), under(name, "test"), under(name, "resolver.arpa"), under(name, "alt"):
		return empty(q, dns.RcodeNameError)
	}
	return nil
}

// rewrite sucht eine eigene Antwort: fertige Nachricht oder Ziel eines Alias, dazu den Grund.
func rewrite(c *Config, f *Filter, q Ask, active bool) (*dns.Msg, string, string) {
	name, typ := q.Name, q.Type
	var hit []*Rewrite
	best := -1
	for i := range c.Rewrites {
		r := &c.Rewrites[i]
		if !r.On {
			continue
		}
		rank := -1
		if r.Domain == name {
			rank = 1000
		} else if d, ok := strings.CutPrefix(r.Domain, "*."); ok && strings.HasSuffix(name, "."+d) {
			rank = len(d)
		}
		if rank > best {
			best, hit = rank, nil
		}
		if rank >= 0 && rank == best {
			hit = append(hit, r)
		}
	}
	if len(hit) == 0 {
		if m, to, rule := f.text.answer(q, active); m != nil || to != "" {
			return m, to, rule
		}
		if c.SafeSearch {
			return nil, safeSearch(name), name
		}
		return nil, "", ""
	}
	m := new(dns.Msg)
	for _, r := range hit {
		if r.Type == "CNAME" {
			if r.Value == name {
				return nil, "", ""
			}
			return nil, r.Value, name
		}
		h := dns.RR_Header{Name: dns.Fqdn(name), Class: dns.ClassINET, Ttl: r.TTL}
		a := netip.MustParseAddr(r.Value)
		if r.Type == "A" && typ == dns.TypeA {
			h.Rrtype = dns.TypeA
			m.Answer = append(m.Answer, &dns.A{Hdr: h, A: net.IP(a.AsSlice())})
		} else if r.Type == "AAAA" && typ == dns.TypeAAAA {
			h.Rrtype = dns.TypeAAAA
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: h, AAAA: net.IP(a.AsSlice())})
		}
	}
	return m, "", name // andere Arten: Name ist da, Eintrag nicht
}
func finishRewrite(q, m *dns.Msg) *dns.Msg {
	r := empty(q, m.Rcode)
	if len(m.Answer) > 0 {
		r.Ns, r.Answer = nil, m.Answer
	}
	return r
}

// safeSearch: von den Anbietern selbst beschriebene Umleitungen.
func safeSearch(name string) string {
	switch name {
	case "www.bing.com", "bing.com":
		return "strict.bing.com"
	case "duckduckgo.com", "www.duckduckgo.com", "start.duckduckgo.com", "duck.com":
		return "safe.duckduckgo.com"
	case "www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com":
		return "restrict.youtube.com"
	}
	if t, ok := strings.CutPrefix(strings.TrimPrefix(name, "www."), "google."); ok {
		l := strings.Split(t, ".")
		if t == "com" || len(l) == 1 && len(t) == 2 || len(l) == 2 && len(l[1]) == 2 && (l[0] == "com" || l[0] == "co") {
			return "forcesafesearch.google.com"
		}
	}
	return ""
}

// localServers: Zuständigkeit für interne Namen. ok heißt: nie an öffentliche Resolver.
func (s *Server) localServers(c *Config, name string) ([]string, bool) {
	best := -1
	var servers []string
	for _, z := range c.Zones {
		if under(name, z.Domain) && len(z.Domain) > best {
			best, servers = len(z.Domain), z.Servers
		}
	}
	if best >= 0 {
		if len(servers) == 0 {
			servers = s.res.local()
		}
		return servers, true
	}
	local := !strings.Contains(name, ".") && name != "" || private172(name)
	for _, z := range localZones {
		local = local || under(name, z)
	}
	for _, z := range s.zones() {
		local = local || under(name, z)
	}
	if !local {
		return nil, false
	}
	return privateOnly(s.res.local()), true
}

// privateOnly: Interne Namen gehen höchstens an Server im eigenen Netz.
func privateOnly(l []string) (r []string) {
	for _, s := range l {
		if a, err := netip.ParseAddr(s); err == nil && !public(a) {
			r = append(r, s)
		}
	}
	return
}
func (s *Server) outgoing(a asked) *dns.Msg {
	q := question(dns.Fqdn(a.name), a.typ)
	q.CheckingDisabled = a.cd
	q.AuthenticatedData = true // nur die Bitte, das Prüfergebnis mitzuteilen
	if a.do {
		q.IsEdns0().SetDo()
	}
	return q
}
func (s *Server) lookup(ctx context.Context, c *Config, a asked, now time.Time, e *Entry, n *note) (*dns.Msg, string, error) {
	k := cacheKey{a.name, a.typ, a.do, a.cd}
	if h := s.cache.get(k, now, 0); h != nil {
		e.Up, n.pre = h.up, h.fresh
		if h.prefetch && c.Prefetch {
			select {
			case s.pre <- k:
			default:
			}
		}
		return h.msg, "cache", nil
	}
	if c.Optimistic {
		if h := s.cache.get(k, now, time.Duration(c.StaleMax)*time.Second); h != nil {
			e.Up = h.up
			if s.cache.again(k, now) {
				go func() {
					x, stop := context.WithTimeout(context.Background(), 2*c.wait()+time.Second)
					defer stop()
					_, _ = s.fetch(x, k, false)
				}()
			}
			return h.msg, "stale", nil
		}
	}
	x, err := s.fetch(ctx, k, false)
	if err != nil || x.m.Rcode == dns.RcodeServerFailure && !final(x.m) {
		if c.Stale {
			if h := s.cache.get(k, now, time.Duration(c.StaleMax)*time.Second); h != nil {
				e.Up = h.up
				return h.msg, "stale", nil
			}
		}
		if err != nil {
			return nil, "", err
		}
	}
	e.Up, n.up = x.up, x.ms
	return x.m.Copy(), "allowed", nil
}

// fetch fragt nach oben; gleiche Fragen zur selben Zeit teilen sich eine Anfrage.
func (s *Server) fetch(ctx context.Context, k cacheKey, prefetch bool) (*answer, error) {
	s.mu.Lock()
	if f := s.flights[k]; f != nil {
		s.mu.Unlock()
		select {
		case <-f.done:
			return f.a, f.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f := &flight{done: make(chan struct{})}
	s.flights[k] = f
	s.mu.Unlock()
	rev := s.cfg.Load()
	var filterRev *Filter
	if s.lists != nil {
		filterRev = s.lists.cur.Load()
	}
	epoch := s.res.epoch.Load()
	f.a, f.err = s.res.ask(ctx, s.outgoing(asked{k.name, k.typ, k.do, k.cd}))
	if s.res.epoch.Load() != epoch {
		f.a, f.err = nil, context.Canceled
	}
	if f.err == nil {
		f.a.m.AuthenticatedData = false
		limitTTL(f.a.m, rev.TTLMin, rev.TTLMax)
	}
	filterUnchanged := s.lists == nil || s.lists.cur.Load() == filterRev
	if f.err == nil && !f.a.fell && s.cfg.Load() == rev && filterUnchanged { // nach einem Wechsel der Einstellungen oder Filter nichts Altes aufheben
		s.cache.put(k, f.a.m, f.a.up, time.Now(), prefetch)
	}
	s.mu.Lock()
	delete(s.flights, k)
	s.mu.Unlock()
	close(f.done)
	return f.a, f.err
}

// prefetcher erneuert häufig gefragte Einträge kurz vor Ablauf, höchstens zehn je Sekunde.
func (s *Server) prefetcher(ctx context.Context) {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case k := <-s.pre:
			c := s.cfg.Load()
			if !c.Prefetch || s.saving() || c.Filter && !c.paused(time.Now()) && s.lists.cur.Load().Decide(askOf(k.name, k.typ, ""), time.Now()).Blocked {
				continue
			}
			go func() {
				x, stop := context.WithTimeout(ctx, 5*time.Second)
				defer stop()
				if _, err := s.fetch(x, k, true); err == nil {
					s.store.prefetched(time.Now())
				}
			}()
			<-t.C
		}
	}
}
