package main

import (
	"container/list"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type cacheKey struct {
	name string
	typ  uint16
	do   bool // DNSSEC-Daten gewünscht
	cd   bool // Prüfung abgeschaltet
}
type cacheItem struct {
	key     cacheKey
	msg     []byte
	at      time.Time
	ttl     time.Duration
	hits    int
	up      string
	pre     int // so oft im Voraus erneuert
	cool    time.Time
	el      *list.Element
	usedPre bool
	signed  bool // abgelaufene DNSSEC-Antworten nicht optimistisch ausliefern
}

// Cache hält gepackte Antworten, begrenzt nach Speicher, verdrängt wird das am längsten Ungenutzte.
type Cache struct {
	mu    sync.Mutex
	m     map[cacheKey]*cacheItem
	lru   *list.List
	size  int
	limit int
}

func newCache(limit int) *Cache {
	return &Cache{m: map[cacheKey]*cacheItem{}, lru: list.New(), limit: limit}
}
func (i *cacheItem) cost() int { return len(i.msg) + len(i.key.name) + 260 }

// ttlOf: kleinste Gültigkeit der Antwort; negative Antworten nach RFC 2308. 0 heißt nicht aufheben.
func ttlOf(m *dns.Msg) time.Duration {
	if m.Truncated || (m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError) {
		return 0
	}
	low, found := uint32(0), false
	take := func(t uint32) {
		if !found || t < low {
			low, found = t, true
		}
	}
	want := false
	for _, r := range m.Answer {
		take(r.Header().Ttl)
		if r.Header().Rrtype == m.Question[0].Qtype {
			want = true
		}
	}
	if !want {
		soa := false
		for _, r := range m.Ns {
			if s, ok := r.(*dns.SOA); ok {
				take(min(s.Hdr.Ttl, s.Minttl, 3600))
				soa = true
			}
		}
		if !soa {
			return 0
		}
	} else {
		for _, r := range m.Ns {
			take(r.Header().Ttl)
		}
	}
	return time.Duration(min(low, 86400)) * time.Second
}

// limitTTL hebt zu kurze Gültigkeiten an und kürzt zu lange; Fehler bleiben, wie sie sind.
func limitTTL(m *dns.Msg, low, high uint32) {
	if m == nil || m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
		return
	}
	sigLimit, signed := signatureTTL(m, time.Now())
	if low == 0 && high == 0 && !signed {
		return
	}
	fit := func(t uint32) uint32 {
		if t = max(t, low); high > 0 {
			t = min(t, high)
		}
		if signed {
			t = min(t, sigLimit)
		}
		return t
	}
	for _, s := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, r := range s {
			if r.Header().Rrtype == dns.TypeOPT {
				continue // das TTL-Feld von OPT enthält EDNS-Flags
			}
			r.Header().Ttl = fit(r.Header().Ttl)
			if x, ok := r.(*dns.SOA); ok {
				x.Minttl = fit(x.Minttl)
			}
		}
	}
}

func signatureTTL(m *dns.Msg, now time.Time) (uint32, bool) {
	var limit uint32
	found := false
	for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			if sig, ok := rr.(*dns.RRSIG); ok {
				remaining := max(int64(sig.Expiration)-now.Unix(), 0)
				if !found || uint32(remaining) < limit {
					limit = uint32(remaining)
				}
				found = true
			}
		}
	}
	return limit, found
}

// again: Darf dieser abgelaufene Eintrag jetzt erneuert werden? Höchstens alle fünf Sekunden, auch wenn niemand antwortet.
func (c *Cache) again(k cacheKey, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	it := c.m[k]
	if it == nil || now.Before(it.cool) {
		return false
	}
	it.cool = now.Add(5 * time.Second)
	return true
}
func (c *Cache) put(k cacheKey, m *dns.Msg, up string, now time.Time, prefetched bool) {
	ttl := ttlOf(m)
	if ttl <= 0 {
		return
	}
	m = m.Copy()
	m.Id = 0
	for i := len(m.Extra) - 1; i >= 0; i-- { // EDNS gilt nur für eine Verbindung
		if m.Extra[i].Header().Rrtype == dns.TypeOPT {
			m.Extra = append(m.Extra[:i], m.Extra[i+1:]...)
		}
	}
	m.Compress = true
	b, err := m.Pack()
	if err != nil {
		return
	}
	_, signed := signatureTTL(m, now)
	it := &cacheItem{key: k, msg: b, at: now, ttl: ttl, up: up, signed: signed}
	c.mu.Lock()
	defer c.mu.Unlock()
	if o := c.m[k]; o != nil {
		if prefetched {
			it.hits, it.pre, it.usedPre = o.hits/2, o.pre+1, true
		}
		c.drop(o)
	}
	it.el = c.lru.PushFront(it)
	c.m[k] = it
	c.size += it.cost()
	for c.size > c.limit && c.lru.Len() > 1 {
		c.drop(c.lru.Back().Value.(*cacheItem))
	}
}
func (c *Cache) drop(i *cacheItem) {
	delete(c.m, i.key)
	c.lru.Remove(i.el)
	c.size -= i.cost()
}

type cached struct {
	msg      *dns.Msg
	up       string
	stale    bool
	prefetch bool // jetzt erneuern
	fresh    bool // Treffer dank Erneuerung im Voraus
}

const prefetchHits = 3

// get zählt die Gültigkeit herunter. stale > 0 erlaubt auch abgelaufene Einträge bis zu diesem Alter.
func (c *Cache) get(k cacheKey, now time.Time, stale time.Duration) *cached {
	c.mu.Lock()
	it := c.m[k]
	if it == nil {
		c.mu.Unlock()
		return nil
	}
	left := it.ttl - now.Sub(it.at)
	if left <= 0 {
		if it.signed || stale <= 0 || -left > stale {
			if stale <= 0 && -left > 24*time.Hour {
				c.drop(it)
			}
			c.mu.Unlock()
			return nil
		}
	}
	r := &cached{up: it.up, stale: left <= 0, fresh: it.usedPre}
	if left > 0 {
		it.hits++
		if it.hits >= prefetchHits && it.ttl >= 30*time.Second && left <= it.ttl/10 && now.After(it.cool) {
			r.prefetch = true
			it.cool = now.Add(30 * time.Second)
		}
	}
	c.lru.MoveToFront(it.el)
	b := it.msg
	gone := uint32(now.Sub(it.at) / time.Second)
	c.mu.Unlock()
	m := new(dns.Msg)
	if m.Unpack(b) != nil {
		return nil
	}
	for _, s := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, x := range s {
			if h := x.Header(); r.stale {
				h.Ttl = 30
			} else {
				h.Ttl -= min(h.Ttl, gone)
			}
		}
	}
	if r.stale {
		m.AuthenticatedData = false // abgelaufene Unterschriften gelten nicht als geprüft
	}
	r.msg = m
	return r
}

type cacheRow struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Data     string `json:"data"`
	TTL      int    `json:"ttl"`
	Hits     int    `json:"hits"`
	Upstream string `json:"upstream"`
	Prefetch int    `json:"prefetch"`
}

func (c *Cache) list(text string, limit int, now time.Time) (rows []cacheRow, total int) {
	rows = []cacheRow{}
	c.mu.Lock()
	var pick []cacheItem
	for e := c.lru.Front(); e != nil; e = e.Next() {
		it := e.Value.(*cacheItem)
		if it.ttl-now.Sub(it.at) <= 0 || (text != "" && !strings.Contains(it.key.name, text)) {
			continue
		}
		if total++; len(pick) < limit {
			pick = append(pick, *it)
		}
	}
	c.mu.Unlock()
	for _, it := range pick {
		m := new(dns.Msg)
		_ = m.Unpack(it.msg)
		var d []string
		for _, r := range m.Answer {
			if r.Header().Rrtype != dns.TypeRRSIG {
				d = append(d, strings.TrimPrefix(r.String(), r.Header().String()))
			}
		}
		if len(d) == 0 {
			d = []string{dns.RcodeToString[m.Rcode]}
		}
		rows = append(rows, cacheRow{it.key.name, dns.TypeToString[it.key.typ], strings.Join(d, ", "), int((it.ttl - now.Sub(it.at)) / time.Second), it.hits, it.up, it.pre})
	}
	return
}
func (c *Cache) flush(name string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for k, it := range c.m {
		if name == "" || k.name == name || strings.HasSuffix(k.name, "."+name) {
			c.drop(it)
			n++
		}
	}
	return n
}
func (c *Cache) resize(limit int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.limit = limit
	for c.size > c.limit && c.lru.Len() > 0 {
		c.drop(c.lru.Back().Value.(*cacheItem))
	}
}
func (c *Cache) state() (n, size int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m), c.size
}
