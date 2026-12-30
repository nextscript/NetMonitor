package main

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
)

const askTimeout = 2500 * time.Millisecond

// peer ist ein eingerichteter Resolver mit seinen Messwerten.
type peer struct {
	u     Upstream
	x     upstream.Upstream
	epoch atomic.Uint64
	mu    sync.Mutex
	ewma  float64 // ms
	errs  float64 // 0..1
	n     int
	fail  int // hintereinander
	last  string
	cool  time.Time
	ring  []float64
	pos   int

	// nur für die Strategie adaptive ausgewertet
	jitter  float64 // geglättete Differenz aufeinanderfolgender Erfolge, ms
	prev    float64 // letzter Erfolg, ms
	okAt    time.Time
	failAt  time.Time
	used    time.Time // letzter Versuch
	back    int       // Fristüberschreitungen hintereinander
	hung    int       // stand noch aus, als ein Zweiter gefragt wurde
	lost    int       // und verlor dann
	seen    int       // davon schon nachgemessen
	behind  int       // verloren, ohne dazwischen einmal zu antworten
	lostAt  time.Time
	out     bool // zurückgestellt, weil der Zweite immer vor ihm da war; kein Fehler
	outTill time.Time
	wake    chan struct{} // geschlossen, sobald er ein Rennen verliert
	stat    stat
	statAt  time.Time
	dirty   bool
	probe   float64 // letzte gelungene Hintergrundprobe, ms
	probeAt time.Time
	tried   time.Time // letzte Probe, auch eine gescheiterte

	// nur für adaptive-plus
	brk    breaker
	loss   float64           // geglättete Verlustquote, auch verlorene Rennen
	health healthObservation // unabhängig von den F/G-Nutzungsmessungen
}

type healthObservation struct {
	state, source, reason    string
	lastAttempt, lastSuccess time.Time
	nextCheck                time.Time
	lastRTT                  float64
	failures                 int
	sequence                 uint64
	checking                 bool
	done                     chan struct{}
}

// observe nimmt nur das jüngste Ergebnis an. Ein abgebrochenes Rennen ist keine Störung.
func (p *peer) observe(start time.Time, ms float64, m *dns.Msg, err error, source string) {
	if errors.Is(err, context.Canceled) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	h := &p.health
	if start.Before(h.lastAttempt) {
		return
	}
	previous := h.lastAttempt
	h.sequence++
	if start.After(h.lastAttempt) {
		h.lastAttempt = start
	}
	h.source = source
	if err == nil && m != nil && (m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError) {
		h.state, h.reason, h.failures = "ok", "", 0
		h.lastSuccess, h.lastRTT = time.Now(), ms
		h.nextCheck = h.lastSuccess.Add(10 * time.Minute)
		return
	}
	if previous.IsZero() || start.Sub(previous) >= time.Second {
		h.failures++
	}
	var invalid x509.CertificateInvalidError
	var host x509.HostnameError
	var authority x509.UnknownAuthorityError
	switch {
	case errors.As(err, &invalid) || errors.As(err, &host) || errors.As(err, &authority):
		h.state, h.reason = "security", "certificate"
		h.nextCheck = time.Now().Add(5 * time.Minute)
		return
	case safeReason(err) == "ipv6":
		h.reason = "ipv6"
	case err != nil && timedOut(err):
		h.reason = "timeout"
	case errors.Is(err, errWrong):
		h.reason = "wrong-answer"
	case err != nil:
		h.reason = "transport"
	case m != nil && m.Rcode == dns.RcodeRefused:
		h.reason = "refused"
	default:
		h.reason = "dns-error"
	}
	if h.failures >= 3 {
		h.state = "down"
	} else {
		h.state = "limited"
	}
	delays := [...]time.Duration{2, 5, 15, 30, 60, 300}
	base := delays[min(max(h.failures, 1)-1, len(delays)-1)] * time.Second
	h.nextCheck = time.Now().Add(base - base/10 + time.Duration(rand.Int64N(int64(base/5))))
}

func safeReason(err error) string {
	if err == nil {
		return ""
	}
	var f *Fail
	if errors.As(err, &f) {
		return f.Code
	}
	var invalid x509.CertificateInvalidError
	var host x509.HostnameError
	var authority x509.UnknownAuthorityError
	if errors.As(err, &invalid) || errors.As(err, &host) || errors.As(err, &authority) {
		return "certificate"
	}
	if timedOut(err) {
		return "timeout"
	}
	if errors.Is(err, errWrong) {
		return "wrong-answer"
	}
	return "transport"
}

func (p *peer) note(ms float64, err error, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.n++
	if err != nil {
		p.errs = p.errs*.85 + .15
		p.fail++
		p.last = err.Error()
		p.failAt = now
		if timedOut(err) {
			p.back++
		}
		if p.fail >= 2 {
			p.cool = now.Add(min(time.Duration(p.fail)*5*time.Second, time.Minute))
		}
		return
	}
	p.errs *= .85
	p.fail = 0
	p.cool = time.Time{}
	if len(p.ring) > 0 {
		p.jitter = .8*p.jitter + .2*math.Abs(ms-p.prev)
	}
	p.prev, p.okAt, p.back, p.behind, p.dirty = ms, now, 0, 0, true
	p.out, p.outTill = false, time.Time{}
	if p.ewma == 0 {
		p.ewma = ms
	}
	p.ewma += (ms - p.ewma) * .2
	if len(p.ring) < 200 {
		p.ring = append(p.ring, ms)
	} else {
		p.ring[p.pos] = ms
		p.pos = (p.pos + 1) % len(p.ring)
	}
}
func (p *peer) resting(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return now.Before(p.cool)
}
func (p *peer) score() float64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return (p.ewma + 1) * (1 + 5*p.errs)
}
func (p *peer) samples() int { p.mu.Lock(); defer p.mu.Unlock(); return p.n }
func median(v []float64) float64 {
	if len(v) == 0 {
		return -1
	}
	s := append([]float64{}, v...)
	sort.Float64s(s)
	if n := len(s); n%2 == 0 {
		return (s[n/2-1] + s[n/2]) / 2
	}
	return s[len(s)/2]
}

// Resolvers wählt aus, wen eine Anfrage erreicht.
type Resolvers struct {
	mu          sync.RWMutex
	peers       []*peer
	router      *peer
	c           *Config
	current     *peer // Automatik: bisherige Wahl
	local       func() []string
	wait        atomic.Int64
	degraded    time.Time // zuletzt Ausweg über Router-DNS
	ad          adaptive
	invalid     map[string]string
	generation  uint64
	epoch       atomic.Uint64
	checkCtx    context.Context
	checkStop   context.CancelFunc
	maintaining atomic.Bool
	checkSem    chan struct{}
	startMu     sync.Mutex
	nextStart   time.Time
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// routerUp fragt die DNS-Server, die das Netz selbst nennt.
type routerUp struct {
	local func() []string
	gates func() []string // Router, nur um Namen von Resolvern nachzuschlagen; darf fehlen
	mu    sync.Mutex
	up    map[string]upstream.Upstream
}

func (r *routerUp) Address() string { return "dhcp" }
func (r *routerUp) Close() error    { return nil }
func (r *routerUp) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	return r.ask(ctx, q, r.local())
}

// server hält je Adresse eine Verbindung.
func (r *routerUp) server(s string) (upstream.Upstream, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if u := r.up[s]; u != nil {
		return u, nil
	}
	u, err := upstream.AddressToUpstream(net.JoinHostPort(s, "53"), &upstream.Options{Logger: quiet, Timeout: 1500 * time.Millisecond})
	if err == nil {
		r.up[s] = u
	}
	return u, err
}

// ask fragt der Reihe nach; schweigt einer, kommt nach kurzer Zeit der nächste dazu, ohne auf ihn zu warten.
func (r *routerUp) ask(ctx context.Context, q *dns.Msg, servers []string) (*dns.Msg, error) {
	servers = servers[:min(len(servers), 3)]
	if len(servers) == 0 {
		return nil, errors.New("no server")
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	type res struct {
		m   *dns.Msg
		err error
	}
	ch := make(chan res, len(servers))
	next, open := 0, 0
	start := func() {
		s := servers[next]
		next++
		open++
		c := q.Copy()
		go func() {
			u, err := r.server(s)
			if err != nil {
				ch <- res{nil, err}
				return
			}
			m, err := u.Exchange(ctx, c)
			ch <- res{m, err}
		}()
	}
	start()
	t := time.NewTicker(300 * time.Millisecond)
	defer t.Stop()
	var err error
	for open > 0 {
		select {
		case x := <-ch:
			if open--; x.err == nil {
				return x.m, nil
			}
			err = x.err
			if next < len(servers) && ctx.Err() == nil {
				start()
			}
		case <-t.C:
			if next < len(servers) {
				start()
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, err
}

// pinned nimmt die eingetragenen IP-Adressen des Servers. Passen sie nicht, etwa weil dort ein anderer DNS-Server steht,
// wird der Name nachgeschlagen. Das Zertifikat wird auf beiden Wegen geprüft.
type pinned struct {
	fixed, named upstream.Upstream
	alt          atomic.Bool
	wait         time.Duration
}

func (p *pinned) Address() string { return p.fixed.Address() }
func (p *pinned) Close() error    { return errors.Join(p.fixed.Close(), p.named.Close()) }
func (p *pinned) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	alt := p.alt.Load()
	a, b := p.fixed, p.named
	if alt {
		a, b = b, a
	}
	half, call := p.wait/2, a.Exchange // der andere Weg braucht auch noch Zeit
	if ctx.Value(tightKey{}) != nil {  // kürzere Frist: auch die wird geteilt
		if end, ok := ctx.Deadline(); ok {
			half = min(half, time.Until(end)/2)
		}
		call = func(ctx context.Context, q *dns.Msg) (*dns.Msg, error) { return exchange(ctx, a, q) }
	}
	part, stop := context.WithTimeout(ctx, half)
	m, err := call(part, q.Copy())
	stop()
	if err == nil || ctx.Err() != nil {
		return m, err
	}
	if m, e := b.Exchange(ctx, q); e == nil {
		p.alt.Store(!alt)
		return m, nil
	}
	return nil, err
}

// bootNames löst den Namen eines eigenen Resolvers einmalig über die DNS-Server des Netzes auf.
type bootNames struct {
	r     *routerUp
	first []string // vom Nutzer festgelegt; das Netz nur, wenn sie nicht antworten
	mu    sync.Mutex
	m     map[string]bootEntry
}
type bootEntry struct {
	a  []netip.Addr
	at time.Time
}

func (b *bootNames) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	k := network + " " + host
	b.mu.Lock()
	e, have := b.m[k]
	b.mu.Unlock()
	if have && time.Since(e.at) < time.Hour {
		return e.a, nil
	}
	var a []netip.Addr
	var err error
	type res struct {
		m   *dns.Msg
		err error
	}
	servers := append([]string{}, b.r.local()...)
	servers = servers[:min(len(servers), 2)]
	if b.r.gates != nil { // falls der eingetragene DNS-Server nicht mehr da ist
		for _, g := range b.r.gates() {
			if !has(servers, g) {
				servers = append(servers, g)
			}
		}
	}
	find := func(ctx context.Context, servers []string) {
		var ch []chan res // beide Adressarten zugleich, IPv4 zuerst in der Liste
		for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
			if network == "ip4" && t == dns.TypeAAAA || network == "ip6" && t == dns.TypeA {
				continue
			}
			q := new(dns.Msg)
			q.SetQuestion(dns.Fqdn(host), t)
			c := make(chan res, 1)
			ch = append(ch, c)
			go func() {
				m, e := b.r.ask(ctx, q, servers)
				c <- res{m, e}
			}()
		}
		for _, c := range ch {
			if x := <-c; x.err != nil {
				err = x.err
			} else {
				a = append(a, addrs(x.m)...)
			}
		}
	}
	if len(b.first) > 0 {
		part, stop := context.WithTimeout(ctx, time.Second)
		find(part, b.first)
		stop()
	}
	if len(a) == 0 {
		find(ctx, servers)
	}
	if len(a) == 0 {
		if have {
			return e.a, nil
		}
		if err == nil {
			err = errors.New("no address for " + host)
		}
		return nil, err
	}
	b.mu.Lock()
	b.m[k] = bootEntry{a, time.Now()}
	b.mu.Unlock()
	return a, nil
}
func addrs(m *dns.Msg) (a []netip.Addr) {
	for _, r := range m.Answer {
		switch x := r.(type) {
		case *dns.A:
			if y, ok := netip.AddrFromSlice(x.A.To4()); ok {
				a = append(a, y)
			}
		case *dns.AAAA:
			if y, ok := netip.AddrFromSlice(x.AAAA.To16()); ok {
				a = append(a, y)
			}
		}
	}
	return
}

var hasV6 = func() bool { // fragt nur die Routentabelle, schickt nichts
	c, err := net.Dial("udp6", "[2001:db8::1]:53")
	if err != nil {
		return false
	}
	defer c.Close()
	a, _ := netip.ParseAddrPort(c.LocalAddr().String())
	return public(a.Addr())
}

func newResolvers(local func() []string) *Resolvers {
	r := &Resolvers{local: local, c: defaults(), ad: adaptive{credit: creditCost}, invalid: map[string]string{}}
	r.checkCtx, r.checkStop = context.WithCancel(context.Background())
	r.checkSem = make(chan struct{}, 4)
	r.router = &peer{u: Upstream{ID: "router", Name: "Router", Addr: "dhcp", Policy: "none"}, x: &routerUp{local: local, up: map[string]upstream.Upstream{}}}
	return r
}
func (r *Resolvers) boot() *bootNames {
	return &bootNames{r: r.router.x.(*routerUp), first: r.c.Bootstrap, m: map[string]bootEntry{}}
}
func (r *Resolvers) make(u Upstream) (*peer, error) {
	if strings.HasPrefix(u.Addr, "sdns://") {
		if err := u.check(); err != nil {
			return nil, err
		}
	}
	if r.c.EncryptedOnly && !u.encrypted() {
		return nil, fail("encryption", "upstream")
	}
	if u.Addr == "dhcp" {
		return &peer{u: u, x: &routerUp{local: r.local, up: map[string]upstream.Upstream{}}}, nil
	}
	o := &upstream.Options{Logger: quiet, Timeout: r.c.wait(), HTTPVersions: []upstream.HTTPVersion{upstream.HTTPVersion2, upstream.HTTPVersion11}}
	var v4, v6 upstream.StaticResolver
	for _, b := range u.Bootstrap {
		if a, err := netip.ParseAddr(b); err == nil && a.Is4() {
			v4 = append(v4, a)
		} else if err == nil {
			v6 = append(v6, a)
		}
	}
	if len(v4) == 0 || hasV6() {
		v4 = append(v4, v6...)
	}
	if len(v4) > 0 {
		o.Bootstrap = v4
	} else {
		if r.c.EncryptedOnly && !isIP(upstreamHost(u)) {
			return nil, fail("bootstrap", "missing pinned address")
		}
		o.Bootstrap = r.boot()
	}
	x, err := upstream.AddressToUpstream(u.Addr, o)
	if err != nil {
		return nil, fail("upstream", err)
	}
	if alt, six := dnscryptV6(u); six {
		if alt == "" {
			return &peer{u: u, x: onlyV6{x}}, nil
		}
		y, err := upstream.AddressToUpstream(alt, o)
		if err != nil {
			return nil, fail("upstream", err)
		}
		if !hasV6() { // die eingetragene Adresse bleibt der zweite Weg, etwa für IPv6 im VPN
			x, y = y, x
		}
		return &peer{u: u, x: &pinned{fixed: x, named: y, wait: r.c.wait()}}, nil
	}
	if !r.c.EncryptedOnly && len(v4) > 0 && upstreamHost(u) != "" && !isIP(upstreamHost(u)) {
		o = o.Clone()
		o.Bootstrap = r.boot()
		if y, err := upstream.AddressToUpstream(u.Addr, o); err == nil {
			x = &pinned{fixed: x, named: y, wait: r.c.wait()}
		}
	}
	return &peer{u: u, x: x}, nil
}

// apply übernimmt die Auswahl; unveränderte Resolver behalten Verbindung und Messwerte.
func (r *Resolvers) apply(c *Config, fresh bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.ad.halt()
	previous := map[string]*peer{}
	for _, p := range r.peers {
		previous[p.u.ID] = p
	}
	invalidate := fresh || r.c.Timeout != c.Timeout || r.c.EncryptedOnly != c.EncryptedOnly || strings.Join(r.c.Bootstrap, ",") != strings.Join(c.Bootstrap, ",")
	for _, u := range c.Upstreams {
		if !u.On {
			continue
		}
		p := previous[u.ID]
		if p == nil || p.u.Addr != u.Addr || strings.Join(p.u.Bootstrap, ",") != strings.Join(u.Bootstrap, ",") {
			invalidate = true
		}
		delete(previous, u.ID)
	}
	if len(previous) > 0 {
		invalidate = true
	}
	// An activation after pauseChecks also needs a live check context.
	// Cancel old health probes on every apply without invalidating productive
	// requests when only display order or names changed.
	r.resetChecksLocked()
	if invalidate {
		r.epoch.Add(1)
	}
	epoch := r.epoch.Load()
	r.router.epoch.Store(epoch)
	r.c = c
	if fresh {
		r.generation++
	}
	r.invalid = map[string]string{}
	r.wait.Store(int64(c.wait()))
	old := map[string]*peer{}
	for _, p := range r.peers {
		old[p.u.ID] = p
	}
	var l []*peer
	for _, u := range c.Upstreams {
		if !u.On {
			continue
		}
		if p := old[u.ID]; p != nil && !fresh && p.u.Addr == u.Addr && strings.Join(p.u.Bootstrap, ",") == strings.Join(u.Bootstrap, ",") {
			delete(old, u.ID)
			p.u = u
			p.epoch.Store(epoch)
			l = append(l, p)
			continue
		}
		if p, err := r.make(u); err == nil {
			p.epoch.Store(epoch)
			l = append(l, p)
		} else {
			var f *Fail
			if errors.As(err, &f) {
				r.invalid[u.ID] = f.Code
			} else {
				r.invalid[u.ID] = "configuration"
			}
		}
	}
	for _, p := range old {
		x := p.x
		time.AfterFunc(2*max(c.wait(), askTimeout), func() { _ = x.Close() })
	}
	r.peers, r.c, r.current = l, c, nil
}

func (r *Resolvers) resetChecksLocked() {
	if r.checkStop != nil {
		r.checkStop()
	}
	r.checkCtx, r.checkStop = context.WithCancel(context.Background())
}

func (r *Resolvers) pauseChecks() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.checkStop != nil {
		r.checkStop()
	}
}

func (r *Resolvers) resumeChecks() {
	r.mu.Lock()
	r.resetChecksLocked()
	r.mu.Unlock()
}

// eligible: Wer darf antworten? Der erste gibt Filterpolitik und Verschlüsselung vor.
func (r *Resolvers) eligible() []*peer {
	if r.c.EncryptedOnly {
		if !r.c.Custom {
			return nil
		}
		var secure []*peer
		for _, p := range r.peers {
			if !p.u.encrypted() {
				continue
			}
			if len(secure) > 0 && p.u.Policy != secure[0].u.Policy && !r.c.Mix {
				continue
			}
			secure = append(secure, p)
		}
		return secure
	}
	if !r.c.Custom || len(r.peers) == 0 {
		return []*peer{r.router}
	}
	f := r.peers[0]
	var l []*peer
	for i, p := range r.peers {
		if i > 0 && (p.u.Policy != f.u.Policy && !r.c.Mix || f.u.encrypted() && !p.u.encrypted()) {
			continue
		}
		l = append(l, p)
	}
	return l
}

var errRefused, errWrong = errors.New("servfail"), errors.New("wrong answer")

// matches: Passt die Antwort zur Frage?
func matches(q, m *dns.Msg) bool {
	return q != nil && len(q.Question) == 1 && m != nil && m.Response && m.Id == q.Id && len(m.Question) == 1 && strings.EqualFold(m.Question[0].Name, q.Question[0].Name) && m.Question[0].Qtype == q.Question[0].Qtype && m.Question[0].Qclass == q.Question[0].Qclass
}

// checkAnswer verlangt für den positiven Testnamen tatsächlich eine passende A-Antwort.
func checkAnswer(q, m *dns.Msg) bool {
	if !matches(q, m) || m.Rcode != dns.RcodeSuccess {
		return false
	}
	name := strings.ToLower(q.Question[0].Name)
	for range 8 {
		alias := ""
		for _, rr := range m.Answer {
			if !strings.EqualFold(rr.Header().Name, name) {
				continue
			}
			switch x := rr.(type) {
			case *dns.A:
				if x.A.To4() != nil {
					return true
				}
			case *dns.CNAME:
				alias = strings.ToLower(x.Target)
			}
		}
		if alias == "" || alias == name {
			return false
		}
		name = alias
	}
	return false
}

// final: Eine ausdrückliche Ablehnung (gesperrt oder DNSSEC-Prüfung gescheitert) wird nicht durch Weiterfragen umgangen.
func final(m *dns.Msg) bool {
	if m.Rcode != dns.RcodeServerFailure && m.Rcode != dns.RcodeRefused && m.Rcode != dns.RcodeNotImplemented {
		return true
	}
	if o := m.IsEdns0(); o != nil {
		for _, x := range o.Option {
			if e, ok := x.(*dns.EDNS0_EDE); ok && (e.InfoCode >= 5 && e.InfoCode <= 12 || e.InfoCode >= 15 && e.InfoCode <= 18) {
				return true
			}
		}
	}
	return false
}
func (r *Resolvers) one(ctx context.Context, p *peer, q *dns.Msg) (*dns.Msg, float64, error) {
	epoch := r.epoch.Load()
	if used := p.epoch.Load(); used != 0 && used != epoch {
		return nil, 0, context.Canceled
	}
	wait := time.Duration(r.wait.Load())
	if wait == 0 {
		wait = askTimeout
	}
	ctx, stop := context.WithTimeout(ctx, wait)
	defer stop()
	t := time.Now()
	m, err := p.x.Exchange(ctx, q)
	ms := float64(time.Since(t).Microseconds()) / 1000
	if r.epoch.Load() != epoch {
		return nil, ms, context.Canceled
	}
	if err == nil && !matches(q, m) {
		err = errWrong
	}
	if errors.Is(err, context.Canceled) {
		return nil, ms, err // abgebrochen, weil ein anderer schneller war
	}
	p.note(ms, err, time.Now())
	p.observe(t, ms, m, err, "request")
	return m, ms, err
}

type answer struct {
	m    *dns.Msg
	up   string
	ms   float64
	fell bool // Klartext-Ausweg
}

// ask befragt die Resolver nach der eingestellten Strategie.
func (r *Resolvers) ask(ctx context.Context, q *dns.Msg) (*answer, error) {
	r.mu.RLock()
	c, l := r.c, r.eligible()
	epoch := r.epoch.Load()
	var fast []cand
	if c.Strategy == "adaptive" || c.Strategy == plus {
		fast = candidates(l)
	}
	r.mu.RUnlock()
	if len(l) == 0 {
		return nil, errRefused
	}
	now := time.Now()
	var weak *answer
	var err error
	if fast != nil {
		var a *answer
		race := r.hedge
		if c.Strategy == plus {
			race = r.steer
		}
		if a, weak, err = race(ctx, c, fast, q); a != nil {
			if r.epoch.Load() != epoch {
				return nil, context.Canceled
			}
			return a, nil
		}
	} else if l = r.order(c, append([]*peer{}, l...), now); c.Strategy == "parallel" && len(l) > 1 {
		weak, err = r.race(ctx, q, l[:min(len(l), 3)])
	} else {
		if !c.Failover {
			l = l[:1]
		}
		for _, p := range l {
			var m *dns.Msg
			var ms float64
			if m, ms, err = r.one(ctx, p, q); err == nil {
				if a := (&answer{m: m, up: p.u.Name, ms: ms}); final(m) {
					if r.epoch.Load() != epoch {
						return nil, context.Canceled
					}
					return a, nil
				} else if weak == nil {
					weak = a
				}
			}
			if ctx.Err() != nil {
				break
			}
		}
	}
	if r.epoch.Load() != epoch {
		return nil, context.Canceled
	}
	if weak != nil {
		return weak, nil
	}
	if c.Custom && c.Fallback && !c.EncryptedOnly && ctx.Err() == nil {
		if m, ms, e := r.one(ctx, r.router, q); e == nil {
			r.mu.Lock()
			r.degraded = now
			r.mu.Unlock()
			return &answer{m, r.router.u.Name, ms, true}, nil
		}
	}
	if err == nil {
		err = errRefused
	}
	return nil, err
}
func (r *Resolvers) order(c *Config, l []*peer, now time.Time) []*peer {
	switch c.Strategy {
	case "auto":
		if rand.IntN(20) == 0 { // gelegentlich den am wenigsten gemessenen fragen
			i := 0
			for k, p := range l {
				if p.samples() < l[i].samples() {
					i = k
				}
			}
			l[0], l[i] = l[i], l[0]
			break
		}
		sort.SliceStable(l, func(a, b int) bool {
			x, y := l[a].samples() < 5, l[b].samples() < 5
			if x != y {
				return x // erst eine Mindestzahl an Messungen
			}
			return l[a].score() < l[b].score()
		})
		r.mu.Lock()
		if cur := r.current; cur != nil && l[0] != cur && l[0].samples() >= 5 && l[0].score() > cur.score()*.8 { // nur bei klarem Vorteil wechseln
			for i, p := range l {
				if p == cur {
					copy(l[1:i+1], l[:i])
					l[0] = cur
				}
			}
		}
		r.current = l[0]
		r.mu.Unlock()
	case "balance":
		sum := 0.
		for _, p := range l {
			sum += 1 / p.score()
		}
		x := rand.Float64() * sum
		for i, p := range l {
			if x -= 1 / p.score(); x <= 0 {
				l[0], l[i] = l[i], l[0]
				break
			}
		}
	}
	sort.SliceStable(l, func(a, b int) bool { return !l[a].resting(now) && l[b].resting(now) })
	return l
}
func (r *Resolvers) race(ctx context.Context, q *dns.Msg, l []*peer) (*answer, error) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	type res struct {
		a   *answer
		err error
	}
	ch := make(chan res, len(l))
	for _, p := range l {
		go func() {
			m, ms, err := r.one(ctx, p, q.Copy())
			ch <- res{&answer{m: m, up: p.u.Name, ms: ms}, err}
		}()
	}
	var weak *answer
	var err error
	for range l {
		x := <-ch
		if x.err != nil {
			err = x.err
		} else if final(x.a.m) {
			return x.a, nil
		} else {
			weak = x.a
		}
	}
	return weak, err
}

type peerRow struct {
	ID                  string  `json:"id"`
	Name                string  `json:"name"`
	Addr                string  `json:"addr"`
	Proto               string  `json:"proto"`
	State               string  `json:"state"` // ok, down, unknown, unused
	Ms                  float64 `json:"ms"`
	P95                 float64 `json:"p95"`
	Errors              float64 `json:"errors"`
	N                   int     `json:"n"`
	Detail              string  `json:"detail,omitempty"`
	Health              string  `json:"health,omitempty"`
	Source              string  `json:"source,omitempty"`
	ReasonCode          string  `json:"reasonCode,omitempty"`
	LastAttemptAt       int64   `json:"lastAttemptAt,omitempty"`
	LastSuccessAt       int64   `json:"lastSuccessAt,omitempty"`
	LastRttMs           float64 `json:"lastRttMs,omitempty"`
	ConsecutiveFailures int     `json:"consecutiveFailures,omitempty"`
	Checking            bool    `json:"checking,omitempty"`
	NextCheckAt         int64   `json:"nextCheckAt,omitempty"`
	SelectionReason     string  `json:"selectionReason,omitempty"`
	Revision            uint64  `json:"revision,omitempty"`
	NetworkGeneration   uint64  `json:"networkGeneration,omitempty"`
	ObservationSequence uint64  `json:"observationSequence,omitempty"`
}

func (p *peer) row(now time.Time) peerRow {
	p.mu.Lock()
	defer p.mu.Unlock()
	w := peerRow{ID: p.u.ID, Name: p.u.Name, Addr: p.u.Addr, Proto: p.u.proto(), State: "ok", Ms: median(p.ring), P95: -1, Errors: p.errs, N: p.n}
	if len(p.u.Bootstrap) > 0 {
		w.Addr = p.u.Bootstrap[0]
	}
	if len(p.ring) >= 20 {
		s := append([]float64{}, p.ring...)
		sort.Float64s(s)
		w.P95 = s[int(math.Ceil(float64(len(s))*.95))-1]
	}
	h := p.health
	w.Health, w.Source, w.ReasonCode, w.LastAttemptAt, w.LastSuccessAt, w.LastRttMs, w.ConsecutiveFailures, w.Checking = h.state, h.source, h.reason, h.lastAttempt.UnixMilli(), h.lastSuccess.UnixMilli(), h.lastRTT, h.failures, h.checking
	w.ObservationSequence = h.sequence
	if !h.nextCheck.IsZero() {
		w.NextCheckAt = h.nextCheck.UnixMilli()
	}
	if h.lastAttempt.IsZero() {
		w.LastAttemptAt = 0
	}
	if h.lastSuccess.IsZero() {
		w.LastSuccessAt = 0
	}
	if h.state == "" {
		w.State, w.Health = "unknown", "unknown"
	} else {
		w.State = h.state
	}
	if h.checking && w.State == "unknown" {
		w.State, w.Health = "checking", "checking"
	}
	if h.state == "ok" && now.Sub(h.lastSuccess) > 15*time.Minute {
		w.State, w.Health = "stale", "stale"
	}
	if h.reason != "" {
		w.Detail = h.reason
	}
	return w
}
func (r *Resolvers) rows() (l []peerRow, degraded bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	use := map[*peer]bool{}
	for _, p := range r.eligible() {
		use[p] = true
	}
	l = []peerRow{}
	if use[r.router] {
		w := r.router.row(time.Now())
		if s := r.local(); len(s) > 0 {
			w.Addr = strings.Join(s, ", ")
		}
		l = append(l, w)
	}
	byID := map[string]*peer{}
	for _, p := range r.peers {
		byID[p.u.ID] = p
	}
	for _, u := range r.c.Upstreams {
		p := byID[u.ID]
		if p == nil {
			w := peerRow{ID: u.ID, Name: u.Name, Addr: u.Addr, Proto: u.proto(), State: "unused", Health: "unused", Ms: -1, P95: -1}
			if !u.On {
				w.State, w.Health = "disabled", "disabled"
				w.SelectionReason = "disabled"
			} else if r.invalid[u.ID] != "" {
				w.State, w.Health, w.ReasonCode = "invalid", "invalid", r.invalid[u.ID]
				w.SelectionReason = "configuration"
			}
			w.Revision, w.NetworkGeneration = r.c.Version, r.generation
			l = append(l, w)
			continue
		}
		w := p.row(time.Now())
		w.Revision, w.NetworkGeneration = r.c.Version, r.generation
		if p.u.Addr == "dhcp" {
			w.Addr = strings.Join(r.local(), ", ")
		}
		if !use[p] {
			w.State, w.Health = "unused", "unused"
			w.SelectionReason = "filter-policy"
			if !r.c.Custom {
				w.SelectionReason = "router-mode"
			}
		}
		l = append(l, w)
	}
	return l, time.Since(r.degraded) < 2*time.Minute
}

// probe prüft alle, die antworten dürfen; zurück kommt, wie viele erreichbar sind.
func (r *Resolvers) probe(ctx context.Context) int {
	return r.check(ctx, "")
}

// check prüft den ausgewählten Transport direkt und verändert keine Strategiemesswerte.
func (r *Resolvers) check(ctx context.Context, id string) int {
	return r.checkMode(ctx, id, false)
}

func (r *Resolvers) checkMode(ctx context.Context, id string, dueOnly bool) int {
	r.mu.RLock()
	l, c, generation := r.eligible(), r.c, r.checkCtx
	r.mu.RUnlock()
	ctx, cancel := context.WithCancel(ctx)
	stopGeneration := context.AfterFunc(generation, cancel)
	defer func() { stopGeneration(); cancel() }()
	var wg sync.WaitGroup
	var mu sync.Mutex
	n := 0
	for _, p := range l {
		if id != "" && p.u.ID != id {
			continue
		}
		if dueOnly {
			p.mu.Lock()
			due := !p.health.checking && !time.Now().Before(p.health.nextCheck)
			p.mu.Unlock()
			if !due {
				continue
			}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.mu.Lock()
			if p.health.checking {
				done := p.health.done
				p.mu.Unlock()
				select {
				case <-done:
				case <-ctx.Done():
					return
				}
				p.mu.Lock()
				ok := p.health.state == "ok"
				p.mu.Unlock()
				if ok {
					mu.Lock()
					n++
					mu.Unlock()
				}
				return
			}
			p.health.checking, p.health.done = true, make(chan struct{})
			p.mu.Unlock()
			defer func() { p.mu.Lock(); p.health.checking = false; close(p.health.done); p.mu.Unlock() }()
			select {
			case r.checkSem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-r.checkSem }()
			r.startMu.Lock()
			startAt := time.Now()
			if r.nextStart.After(startAt) {
				startAt = r.nextStart
			}
			r.nextStart = startAt.Add(500 * time.Millisecond)
			r.startMu.Unlock()
			pause := time.NewTimer(time.Until(startAt))
			defer pause.Stop()
			select {
			case <-pause.C:
			case <-ctx.Done():
				return
			}
			if dueOnly {
				p.mu.Lock()
				fresh := time.Now().Before(p.health.nextCheck)
				p.mu.Unlock()
				if fresh {
					return
				}
			}
			q := question("example.com.", dns.TypeA)
			start := time.Now()
			x, stop := context.WithTimeout(ctx, max(c.wait(), 4*time.Second))
			m, err := p.x.Exchange(x, q)
			if err == nil && matches(q, m) && (m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError) && !checkAnswer(q, m) {
				q = question("example.net.", dns.TypeA)
				m, err = p.x.Exchange(x, q)
			}
			if x.Err() != nil {
				m, err = nil, x.Err()
			}
			stop()
			if err == nil && (!matches(q, m) || m.Rcode == dns.RcodeNameError || m.Rcode == dns.RcodeSuccess && !checkAnswer(q, m)) {
				err = errWrong
			}
			p.observe(start, float64(time.Since(start).Microseconds())/1000, m, err, "check")
			if err == nil && checkAnswer(q, m) {
				mu.Lock()
				n++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return n
}

// maintain plant nur fällige Statusprüfungen ein. Produktive Erfolge schieben die nächste Probe hinaus.
func (r *Resolvers) maintain(ctx context.Context, now time.Time) {
	if !r.maintaining.CompareAndSwap(false, true) {
		return
	}
	r.mu.RLock()
	l := r.eligible()
	r.mu.RUnlock()
	due := false
	for _, p := range l {
		p.mu.Lock()
		if !p.health.checking && !now.Before(p.health.nextCheck) {
			due = true
		}
		p.mu.Unlock()
		if due {
			break
		}
	}
	if !due {
		r.maintaining.Store(false)
		return
	}
	go func() { defer r.maintaining.Store(false); r.checkMode(ctx, "", true) }()
}
func question(name string, t uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, t)
	q.SetEdns0(1232, false)
	return q
}

// dial verbindet für Downloads und löst Namen über die gewählten Resolver auf, nie über Windows.
func (r *Resolvers) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 10 * time.Second, Control: publicOnly}
	if _, err := netip.ParseAddr(host); err == nil {
		return d.DialContext(ctx, network, addr)
	}
	types := []uint16{dns.TypeA}
	if hasV6() {
		types = append(types, dns.TypeAAAA)
	}
	err = errors.New("no address for " + host)
	for _, t := range types {
		a, e := r.ask(ctx, question(dns.Fqdn(host), t))
		if e != nil {
			err = e
			continue
		}
		for _, ip := range addrs(a.m) {
			c, e := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if e == nil {
				return c, nil
			}
			err = e
		}
	}
	return nil, err
}

type benchRow struct {
	ID     string  `json:"id"`
	Cold   float64 `json:"cold"` // Name, den der Resolver noch nicht kennt
	Warm   float64 `json:"warm"` // bekannter Name, dort meist schon im Cache
	Fails  int     `json:"fails"`
	Detail string  `json:"detail,omitempty"`
}

// bench misst echte DNS-Anfragen; wenige und nacheinander, damit kein Anbieter belastet wird.
func (r *Resolvers) bench(ctx context.Context, u Upstream) benchRow {
	w := benchRow{ID: u.ID, Cold: -1, Warm: -1}
	r.mu.RLock()
	p, err := r.make(u)
	r.mu.RUnlock()
	if err != nil {
		w.Fails, w.Detail = 1, safeReason(err)
		return w
	}
	defer p.x.Close()
	var cold, warm []float64
	for i, h := range []string{"example.com", "wikipedia.org", "github.com", "microsoft.com", "archive.org"} {
		q := question(dns.Fqdn(h), dns.TypeA)
		start := time.Now()
		m, ms, err := r.one(ctx, p, q)
		if err == nil && m.Rcode == dns.RcodeSuccess {
			r.mu.RLock()
			for _, current := range r.peers {
				if current.u.ID == u.ID && current.u.Addr == u.Addr && strings.Join(current.u.Bootstrap, ",") == strings.Join(u.Bootstrap, ",") {
					current.observe(start, ms, m, nil, "benchmark")
					break
				}
			}
			r.mu.RUnlock()
		}
		if err == nil && i > 0 { // die erste Anfrage enthält den Verbindungsaufbau
			warm = append(warm, ms)
		}
		if err == nil && i > 0 {
			var c float64
			if _, c, err = r.one(ctx, p, question("nm"+randomID()+"."+dns.Fqdn(h), dns.TypeA)); err == nil {
				cold = append(cold, c)
			}
		}
		if err != nil {
			w.Fails++
			w.Detail = safeReason(err)
			if w.Fails > 1 && len(warm) == 0 {
				break
			}
		}
	}
	w.Cold, w.Warm = median(cold), median(warm)
	return w
}
func randomID() string {
	const a = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 10)
	for i := range b {
		b[i] = a[rand.IntN(len(a))]
	}
	return string(b)
}

// upstreamHost: Name des Servers, für Prüfungen auf Schleifen.
func upstreamHost(u Upstream) string {
	if p, err := url.Parse(u.Addr); err == nil {
		return p.Hostname()
	}
	return ""
}
