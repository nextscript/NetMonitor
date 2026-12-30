// Lokaler DNS-Dienst von NetMonitor: Resolver, Filter, Cache und Verlauf.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ameshkov/dnsstamps"
	"golang.org/x/net/idna"
)

const Schema = 1

// Fail trägt einen festen Code, den die Oberfläche übersetzt, und einen technischen Zusatz.
// Path nennt die Stelle in den Einstellungen, etwa lists[2].url.
type Fail struct{ Code, Detail, Path string }

func (f *Fail) Error() string { return f.Code + ": " + f.Detail }
func fail(code string, detail any) error {
	return &Fail{Code: code, Detail: fmt.Sprint(detail)}
}

// at ergänzt die Stelle, an der ein Fehler auftrat.
func at(err error, path string, i int) error {
	var f *Fail
	if errors.As(err, &f) && f.Path == "" {
		return &Fail{f.Code, f.Detail, fmt.Sprintf("%s[%d]", path, i)}
	}
	return err
}

type Upstream struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Addr      string   `json:"addr"` // dhcp, 1.1.1.1, tcp://, tls://, https://, h3://, quic://, sdns://
	Bootstrap []string `json:"bootstrap,omitempty"`
	Policy    string   `json:"policy"` // none, security, ads, family
	On        bool     `json:"on"`
}
type List struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url,omitempty"` // leer: eingefügte Liste
	Category string `json:"category"`      // ads, tracking, telemetry, malware, other
	On       bool   `json:"on"`
	Classify bool   `json:"classify,omitempty"` // ordnet nur ein, sperrt nichts
	Allow    bool   `json:"allow,omitempty"`    // Whitelist: jede Zeile erlaubt, statt zu sperren
}
type Rule struct {
	ID     string `json:"id"`
	Domain string `json:"domain"`
	Kind   string `json:"kind"` // exact, sub (mit Subdomains), wild (nur Subdomains), regex
	Allow  bool   `json:"allow"`
	On     bool   `json:"on"`
	Until  int64  `json:"until,omitempty"` // Millisekunden, 0 = dauerhaft
	Note   string `json:"note,omitempty"`
}
type Rewrite struct {
	ID     string `json:"id"`
	Domain string `json:"domain"`
	Type   string `json:"type"` // A, AAAA, CNAME
	Value  string `json:"value"`
	TTL    uint32 `json:"ttl"`
	On     bool   `json:"on"`
}
type Zone struct {
	Domain  string   `json:"domain"`
	Servers []string `json:"servers"`
}
type Config struct {
	Schema        int        `json:"schema"`
	Version       uint64     `json:"version"`
	On            bool       `json:"on"`     // Windows fragt den lokalen Dienst
	Filter        bool       `json:"filter"` // Adblocker
	Custom        bool       `json:"custom"` // gewählte Resolver statt Router
	PauseUntil    int64      `json:"pauseUntil"`
	Upstreams     []Upstream `json:"upstreams"`
	Strategy      string     `json:"strategy"` // priority, auto, parallel, balance, adaptive, adaptive-plus
	Adaptive      Tuning     `json:"adaptive"` // Feineinstellung von adaptive-plus, 0 = Standard
	Failover      bool       `json:"failover"`
	Mix           bool       `json:"mix"`                     // Ersatz auch mit anderer Filterpolitik
	Fallback      bool       `json:"fallback"`                // ausdrücklich erlaubt: Router-DNS im Klartext, wenn nichts mehr antwortet
	EncryptedOnly bool       `json:"encryptedOnly,omitempty"` // nur authentifizierte Upstreams, kein Router-Ersatz
	Prefetch      bool       `json:"prefetch"`
	Stale         bool       `json:"stale"`
	StaleMax      int        `json:"staleMax"` // Sekunden
	CacheMB       int        `json:"cacheMB"`
	Profile       string     `json:"profile"` // light, normal, pro, custom
	Lists         []List     `json:"lists"`
	UpdateHours   int        `json:"updateHours"` // 0 = nur von Hand
	Rules         []Rule     `json:"rules"`       // nur noch befristete Ausnahmen; der Rest steht in Own
	Own           string     `json:"own"`         // eigene Regeln, eine je Zeile
	Rewrites      []Rewrite  `json:"rewrites"`
	BlockMode     string     `json:"blockMode"` // default (Adresse aus einer Hosts-Regel gilt), zero, nxdomain, refused, custom
	BlockV4       string     `json:"blockV4"`
	BlockV6       string     `json:"blockV6"`
	BlockTTL      uint32     `json:"blockTTL"`   // Sekunden
	TTLMin        uint32     `json:"ttlMin"`     // 0 = wie geliefert
	TTLMax        uint32     `json:"ttlMax"`     // 0 = wie geliefert
	Optimistic    bool       `json:"optimistic"` // Abgelaufenes sofort ausgeben und im Hintergrund erneuern
	Timeout       int        `json:"timeout"`    // Sekunden je Resolver, 0 = automatisch
	Bootstrap     []string   `json:"bootstrap"`  // schlagen Namen von Resolvern nach; leer: DNS des Netzes
	Rate          int        `json:"rate"`       // Anfragen je Sekunde und Gerät im Heimnetz, 0 = unbegrenzt
	Zones         []Zone     `json:"zones"`
	Log           bool       `json:"log"`
	LogHours      int        `json:"logHours"`
	Walls         string     `json:"walls"` // Adblock-Erkennung ins Leere laufen lassen: off, normal, strong
	SafeSearch    bool       `json:"safeSearch"`
	Strict        bool       `json:"strict"` // kein Programm soll mit eigenem DNS am Filter vorbei
	Apps          bool       `json:"apps"`   // Programme zuordnen
	Adapters      []string   `json:"adapters"`
	Lan           bool       `json:"lan"`
	LanAdapters   []string   `json:"lanAdapters"`
	Api           Api        `json:"api"` // Schnittstelle für Dashboards, siehe api.go
}

func defaults() *Config {
	c := &Config{Schema: Schema, Version: 1, Filter: true, Custom: true, Strategy: "priority", Failover: true, Prefetch: true, StaleMax: 3600, CacheMB: 32, Profile: "custom", UpdateHours: 24, BlockMode: "default", BlockTTL: 10, TTLMin: 300, TTLMax: 84600, Walls: wallsNormal, Rate: 30, Log: true, LogHours: 24, Strict: true, Apps: true}
	c.Lists = append(c.Lists, builtinLists...)
	c.fill()
	return c
}
func (c *Config) fill() {
	if c.Upstreams == nil {
		c.Upstreams = []Upstream{}
	}
	if c.Lists == nil {
		c.Lists = []List{}
	}
	if c.Rules == nil {
		c.Rules = []Rule{}
	}
	if c.Rewrites == nil {
		c.Rewrites = []Rewrite{}
	}
	if c.Zones == nil {
		c.Zones = []Zone{}
	}
	if c.Bootstrap == nil {
		c.Bootstrap = []string{}
	}
	if c.Adapters == nil {
		c.Adapters = []string{}
	}
	if c.LanAdapters == nil {
		c.LanAdapters = []string{}
	}
	if c.Api.Port == 0 {
		c.Api.Port = apiPort
	}
	if c.Api.User == "" {
		c.Api.User = apiUser
	}
}
func (c *Config) list(id string) *List {
	for i := range c.Lists {
		if c.Lists[i].ID == id {
			return &c.Lists[i]
		}
	}
	return nil
}
func (c *Config) clone() *Config {
	b, _ := json.Marshal(c)
	n := &Config{}
	_ = json.Unmarshal(b, n)
	n.fill()
	return n
}

// wait: so lange darf ein Resolver für eine Antwort brauchen.
func (c *Config) wait() time.Duration {
	if c.Timeout > 0 {
		return time.Duration(c.Timeout) * time.Second
	}
	return askTimeout
}
func (c *Config) paused(now time.Time) bool {
	return c.PauseUntil < 0 || c.PauseUntil > now.UnixMilli()
}

// normal bringt einen Namen in die Form, in der auch Anfragen verglichen werden. Leer heißt ungültig.
func normal(s string) string {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			a, err := idna.Lookup.ToASCII(s)
			if err != nil {
				return ""
			}
			s = a
			break
		}
	}
	if len(s) == 0 || len(s) > 253 || !plainHost(s) {
		return ""
	}
	return s
}

// plainHost prüft wie hostRe, aber ohne regulären Ausdruck; bei einer Million Regeln zählt das.
func plainHost(s string) bool {
	l := 0
	for i := 0; i < len(s); i++ {
		b := s[i]
		switch {
		case b == '.':
			if l == 0 {
				return false
			}
			l = 0
			continue
		case b == '-':
			if l == 0 {
				return false
			}
		case b >= 'a' && b <= 'z', b >= '0' && b <= '9', b == '_':
		default:
			return false
		}
		if l++; l > 63 {
			return false
		}
	}
	return l > 0 // ein Strich am Ende ist gegen die Regeln, aber im DNS gibt es solche Namen
}
func isIP(s string) bool { _, err := netip.ParseAddr(s); return err == nil }

func (u *Upstream) proto() string {
	switch {
	case u.Addr == "dhcp":
		return "dhcp"
	case strings.HasPrefix(u.Addr, "sdns://"):
		if s, err := dnsstamps.NewServerStampFromString(u.Addr); err == nil {
			switch s.Proto {
			case dnsstamps.StampProtoTypeDoH:
				return "https"
			case dnsstamps.StampProtoTypeTLS:
				return "tls"
			case dnsstamps.StampProtoTypeDoQ:
				return "quic"
			case dnsstamps.StampProtoTypePlain:
				return "udp"
			}
		}
		return "dnscrypt"
	}
	if i := strings.Index(u.Addr, "://"); i > 0 {
		return u.Addr[:i]
	}
	return "udp"
}
func (u *Upstream) encrypted() bool {
	switch u.proto() {
	case "udp", "tcp", "dhcp":
		return false
	}
	return true
}
func (u *Upstream) check() error {
	bad := func(d string) error { return fail("upstream", d) }
	if strings.TrimSpace(u.Name) == "" || u.ID == "" {
		return bad(u.Addr)
	}
	switch u.Policy {
	case "none", "security", "ads", "family":
	default:
		return bad(u.Policy)
	}
	for _, b := range u.Bootstrap {
		if a, err := netip.ParseAddr(b); err != nil || a.IsLoopback() || a.IsUnspecified() {
			return bad(b)
		}
	}
	if u.Addr == "dhcp" {
		return nil
	}
	if strings.HasPrefix(u.Addr, "sdns://") {
		s, err := dnsstamps.NewServerStampFromString(u.Addr)
		if err != nil {
			return fail("stamp", "invalid DNS stamp")
		}
		switch s.Proto {
		case dnsstamps.StampProtoTypeDNSCrypt, dnsstamps.StampProtoTypeDoH, dnsstamps.StampProtoTypeTLS, dnsstamps.StampProtoTypeDoQ, dnsstamps.StampProtoTypePlain:
			return nil
		}
		return fail("stamp", "unsupported DNS stamp")
	}
	host := u.Addr
	if strings.Contains(host, "://") {
		p, err := url.Parse(u.Addr)
		if err != nil || p.Host == "" || p.User != nil {
			return bad(u.Addr)
		}
		switch p.Scheme {
		case "https", "h3":
		case "udp", "tcp", "tls", "quic":
			if p.Path != "" && p.Path != "/" {
				return bad(u.Addr)
			}
		default:
			return bad(u.Addr)
		}
		host = p.Hostname()
	} else if a, err := netip.ParseAddrPort(host); err == nil {
		host = a.Addr().String()
	}
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() { // eine Schleife zu sich selbst
			return bad(u.Addr)
		}
		return nil
	}
	if !strings.Contains(u.Addr, "://") || normal(host) == "" || !strings.Contains(host, ".") {
		return bad(u.Addr)
	}
	return nil
}
func (r *Rule) check() error {
	if r.Kind == "regex" {
		if len(r.Domain) > 500 || r.Domain == "" {
			return fail("rule", r.Domain)
		}
		if _, err := regexp.Compile(r.Domain); err != nil {
			return fail("rule", err)
		}
		return nil
	}
	n := normal(r.Domain)
	if n == "" || isIP(n) || (r.Kind != "exact" && r.Kind != "sub" && r.Kind != "wild") {
		return fail("rule", r.Domain)
	}
	r.Domain = n
	return nil
}
func (r *Rewrite) check() error {
	d := strings.TrimPrefix(r.Domain, "*.")
	n := normal(d)
	if n == "" {
		return fail("rewrite", r.Domain)
	}
	if d != r.Domain {
		n = "*." + n
	}
	r.Domain = n
	switch r.Type {
	case "A", "AAAA":
		a, err := netip.ParseAddr(r.Value)
		if err != nil || a.Is4() != (r.Type == "A") || a.Zone() != "" {
			return fail("rewrite", r.Value)
		}
	case "CNAME":
		if r.Value = normal(r.Value); r.Value == "" || r.Value == r.Domain {
			return fail("rewrite", r.Domain)
		}
	default:
		return fail("rewrite", r.Type)
	}
	if r.TTL < 1 || r.TTL > 86400 {
		r.TTL = 300
	}
	return nil
}
func (c *Config) check() error {
	in := func(v string, l ...string) bool {
		for _, x := range l {
			if x == v {
				return true
			}
		}
		return false
	}
	if c.Schema != Schema {
		return fail("schema", c.Schema)
	}
	if !in(c.Strategy, "priority", "auto", "parallel", "balance", "adaptive", plus) || !in(c.BlockMode, "default", "nxdomain", "refused", "zero", "custom") || !in(c.Walls, "", wallsOff, wallsNormal, wallsStrong) || !in(c.Profile, "light", "normal", "pro", "custom") {
		return fail("config", "mode")
	}
	c.Adaptive.check()
	c.CacheMB = min(max(c.CacheMB, 4), 256)
	c.LogHours = min(max(c.LogHours, 1), 24*30)
	c.StaleMax = min(max(c.StaleMax, 60), 86400)
	c.UpdateHours = min(max(c.UpdateHours, 0), 24*30)
	c.BlockTTL, c.TTLMin, c.TTLMax = min(c.BlockTTL, 86400), min(c.TTLMin, 86400), min(c.TTLMax, 86400)
	c.Timeout, c.Rate = min(max(c.Timeout, 0), 30), min(max(c.Rate, 0), 10000)
	if c.TTLMax > 0 && c.TTLMin > c.TTLMax {
		return fail("ttl", "")
	}
	if err := c.Api.check(); err != nil {
		return err
	}
	for i, s := range []string{c.BlockV4, c.BlockV6} {
		if a, err := netip.ParseAddr(s); s != "" && (err != nil || a.Zone() != "" || a.Is4() != (i == 0)) {
			return fail("address", s)
		}
	}
	for _, s := range c.Bootstrap {
		if a, err := netip.ParseAddr(s); err != nil || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() {
			return fail("address", s)
		}
	}
	if len(c.Bootstrap) > 8 {
		return fail("address", len(c.Bootstrap))
	}
	ids, addr := map[string]bool{}, map[string]bool{}
	uniq := func(id string) error {
		if id == "" || ids[id] || len(id) > 64 || !regexp.MustCompile(`^[A-Za-z0-9._-]+$`).MatchString(id) {
			return fail("config", "id "+id)
		}
		ids[id] = true
		return nil
	}
	for i := range c.Upstreams {
		u := &c.Upstreams[i]
		if err := errors.Join(uniq(u.ID), u.check()); err != nil {
			return at(first(err), "upstreams", i)
		}
		if addr[u.Addr] {
			return at(fail("duplicate", u.Addr), "upstreams", i)
		}
		addr[u.Addr] = true
	}
	if len(c.Own) > maxOwn {
		return fail("own", "")
	}
	for i := range c.Lists {
		l := &c.Lists[i]
		l.Classify = false // bis 1.1.4 ordneten zwei Listen nur ein; jetzt sperrt jede eingeschaltete
		if err := uniq(l.ID); err != nil {
			return at(err, "lists", i)
		}
		if !in(l.Category, categories...) || strings.TrimSpace(l.Name) == "" {
			return at(fail("list", l.Name), "lists", i)
		}
		if l.URL != "" {
			if p, err := url.Parse(l.URL); err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil {
				return at(fail("list", l.URL), "lists", i)
			}
		}
	}
	for i := range c.Rules {
		if err := errors.Join(uniq(c.Rules[i].ID), c.Rules[i].check()); err != nil {
			return first(err)
		}
	}
	for i := range c.Rewrites {
		if err := errors.Join(uniq(c.Rewrites[i].ID), c.Rewrites[i].check()); err != nil {
			return at(first(err), "rewrites", i)
		}
	}
	for i := range c.Zones {
		z := &c.Zones[i]
		if z.Domain = normal(z.Domain); z.Domain == "" {
			return at(fail("zone", ""), "zones", i)
		}
		for _, s := range z.Servers {
			a, err := netip.ParseAddr(s)
			if err != nil || a.IsLoopback() || a.IsUnspecified() {
				return at(fail("zone", s), "zones", i)
			}
		}
	}
	return nil
}
func first(err error) error {
	var f *Fail
	if errors.As(err, &f) {
		return f
	}
	return err
}

// writeFile ersetzt eine Datei in einem Zug; ein Absturz lässt die alte stehen.
func writeFile(path string, b []byte) error {
	t := path + ".tmp"
	f, err := os.OpenFile(t, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(t)
		return err
	}
	return os.Rename(t, path)
}
func loadConfig(dir string) (*Config, error) {
	var c Config
	ok, err := get(filepath.Join(dir, "adblock"+ext), kindAdblock, &c, func(c *Config) error { c.fill(); return c.check() })
	if ok {
		if err != nil {
			err = fmt.Errorf("%w: %v", errPrevious, err)
		}
		c.adoptWalls()
		return &c, err
	}
	if b := legacy(dir, "config.json"); err == nil && b != nil {
		if o, e := oldConfig(b); e == nil {
			return o, nil
		}
	}
	return defaults(), errors.Join(err, brokenOld(dir, "config.json"))
}
