package main

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/netutil"
)

// Schnittstelle für Dashboards wie Homarr. Sie spricht denselben Dialekt wie AdGuard Home, aber nur so viel,
// wie zum Anzeigen der Zahlen und zum Pausieren nötig ist. Ab Werk aus.
const (
	apiUser = "netmonitor"
	apiPort = 3080
	apiRule = "NetMonitor API"
	apiMax  = 365 * 24 * time.Hour // längste Pause
)

// Api steht in den Einstellungen; vom Passwort nur ein langsamer, gesalzener Hash.
type Api struct {
	On   bool   `json:"on"`
	Port int    `json:"port"`
	Lan  bool   `json:"lan"`
	User string `json:"user"`
	Salt string `json:"salt,omitempty"`
	Hash string `json:"hash,omitempty"`
}
type apiState struct {
	On    bool     `json:"on"`
	Port  int      `json:"port"`
	Lan   bool     `json:"lan"`
	User  string   `json:"user"`
	Pass  bool     `json:"pass"` // ein Passwort ist gesetzt
	URLs  []string `json:"urls"`
	Error string   `json:"error,omitempty"`
}
type apiServer struct {
	mu    sync.Mutex
	open  []*http.Server
	urls  []string
	bad   string
	retry bool // eine Adresse ließ sich nicht öffnen
	salt  string
	good  atomic.Pointer[[32]byte]
	slow  sync.Mutex
}

func (s *apiServer) state(c *Config) apiState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return apiState{c.Api.On, c.Api.Port, c.Api.Lan, c.Api.User, c.Api.Hash != "", append([]string{}, s.urls...), s.bad}
}
func (s *apiServer) close() {
	s.mu.Lock()
	l := s.open
	s.open, s.urls, s.bad, s.retry = nil, nil, "", false
	s.mu.Unlock()
	for _, x := range l {
		_ = x.Close()
	}
}
func (s *apiServer) listen(addr string, h http.Handler) error {
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		return err
	}
	x := &http.Server{Handler: h, ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	s.mu.Lock()
	s.open = append(s.open, x)
	s.urls = append(s.urls, "http://"+l.Addr().String())
	s.mu.Unlock()
	go func() { _ = x.Serve(netutil.LimitListener(l, 64)) }()
	return nil
}

// openAPI öffnet die Schnittstelle neu, wie es die Einstellungen sagen. a.mu ist dabei gesperrt.
func (a *App) openAPI() error {
	a.api.close()
	c := a.cfg().Api
	if !c.On {
		if !a.dry {
			_ = allowIn(apiRule, "api-rule", nil, 0)
		}
		return nil
	}
	port := fmt.Sprint(c.Port)
	if err := a.api.listen(net.JoinHostPort("127.0.0.1", port), a.apiHandler(netip.MustParsePrefix("127.0.0.0/8"))); err != nil {
		a.api.mu.Lock()
		a.api.bad, a.api.retry = err.Error(), true
		a.api.mu.Unlock()
		return fail("apiport", err)
	}
	if a.dry {
		return nil
	}
	n, bad, retry := 0, "", false
	if c.Lan {
		for _, x := range wanted(a.net.Load().list, nil) { // Adapter mit Router, nie VPN
			for i, ip := range x.V4 {
				p, e := netip.ParsePrefix(x.Net[i])
				if e != nil || !p.Addr().IsPrivate() { // nie an einer öffentlichen Adresse
					continue
				}
				if e = a.api.listen(net.JoinHostPort(ip, port), a.apiHandler(p)); e != nil {
					bad, retry = e.Error(), true
				} else {
					n++
				}
			}
		}
		if n == 0 && bad == "" {
			bad = "no private address"
		}
	}
	if n == 0 {
		_ = allowIn(apiRule, "api-rule", nil, 0)
	} else if e := allowIn(apiRule, "api-rule", []string{"TCP"}, c.Port); e != nil {
		bad = e.Error()
	}
	a.api.mu.Lock()
	a.api.bad, a.api.retry = bad, retry
	a.api.mu.Unlock()
	return nil
}

// followAPI: anderes Netz oder vorher belegter Anschluss.
func (a *App) followAPI(changed bool) {
	c := a.cfg().Api
	a.api.mu.Lock()
	again := a.api.retry || changed && c.Lan
	a.api.mu.Unlock()
	if c.On && again {
		_ = a.openAPI()
	}
}

// apiWish: was die Oberfläche einstellen will. Ein leeres Passwort lässt das alte gelten.
type apiWish struct {
	On, Lan        bool
	Port           int
	User, Password string
}

// setAPI schaltet um. Klappt das Öffnen nicht, bleibt alles wie vorher.
func (a *App) setAPI(d apiWish) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	old := a.cfg().Api
	n := Api{d.On, d.Port, d.Lan, strings.TrimSpace(d.User), old.Salt, old.Hash}
	if err := n.check(); err != nil {
		return err
	}
	if d.Password != "" {
		if l := utf8.RuneCountInString(d.Password); l < 8 || len(d.Password) > 256 {
			return fail("apipass", "")
		}
		n.Salt = rand.Text()
		n.Hash = apiHash(d.Password, n.Salt)
	}
	if n.On && n.Hash == "" {
		return fail("apipass", "")
	}
	set := func(v Api) error { return a.changeLocked(func(c *Config) error { c.Api = v; return nil }) }
	if err := set(n); err != nil {
		return err
	}
	if n.On == old.On && n.Lan == old.Lan && n.Port == old.Port {
		return nil // nur der Zugang ist neu, die Anschlüsse bleiben offen
	}
	if err := a.openAPI(); err != nil {
		_ = set(old)
		_ = a.openAPI()
		return err
	}
	return nil
}
func (p *Api) check() error {
	if p.Port < 1024 || p.Port > 65535 {
		return fail("apiport", p.Port)
	}
	if p.User == "" || len(p.User) > 64 || strings.ContainsFunc(p.User, func(r rune) bool { return r == ':' || !unicode.IsPrint(r) }) { // der Doppelpunkt trennt Name und Passwort
		return fail("apiuser", p.User)
	}
	return nil
}
func apiHash(pass, salt string) string {
	h, err := pbkdf2.Key(sha256.New, pass, []byte(salt), 210000, 32)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(h)
}

// allowed prüft Name und Passwort. Die letzte richtige Anmeldung bleibt gemerkt, denn Dashboards fragen alle paar Sekunden;
// falsche laufen nacheinander durch den langsamen Hash, das bremst Raten.
func (s *apiServer) allowed(c Api, user, pass string) bool {
	if c.Hash == "" || len(pass) > 256 {
		return false
	}
	k := sha256.Sum256([]byte(s.salt + "\x00" + c.User + "\x00" + c.Salt + c.Hash + "\x00" + user + "\x00" + pass))
	if g := s.good.Load(); g != nil && subtle.ConstantTimeCompare(g[:], k[:]) == 1 {
		return true
	}
	s.slow.Lock()
	defer s.slow.Unlock()
	if subtle.ConstantTimeCompare([]byte(apiHash(pass, c.Salt)), []byte(c.Hash))&subtle.ConstantTimeCompare([]byte(user), []byte(c.User)) != 1 {
		return false
	}
	s.good.Store(&k)
	return true
}

// shown: Einstellungen für die Oberfläche. Der Zugang zur Schnittstelle gehört nicht dazu, sonst stünde er auch in adblock.json.
func (a *App) shown() *Config {
	c := *a.cfg()
	c.Api = Api{}
	return &c
}

func (a *App) apiHandler(from netip.Prefix) http.Handler {
	m := http.NewServeMux()
	send := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	m.HandleFunc("GET /control/status", func(w http.ResponseWriter, _ *http.Request) { send(w, a.apiStatus()) })
	m.HandleFunc("GET /control/stats", func(w http.ResponseWriter, _ *http.Request) { send(w, apiStats(a.store.summary(24, time.Now()))) })
	m.HandleFunc("GET /control/filtering/status", func(w http.ResponseWriter, _ *http.Request) { send(w, a.apiFilters()) })
	m.HandleFunc("POST /control/protection", a.apiProtect)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, err := netip.ParseAddrPort(r.RemoteAddr); err != nil || !from.Contains(p.Addr().Unmap()) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		u, p, _ := r.BasicAuth()
		if !a.api.allowed(a.cfg().Api, u, p) {
			h.Set("WWW-Authenticate", `Basic realm="NetMonitor"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		m.ServeHTTP(w, r)
	})
}
func (a *App) apiStatus() map[string]any {
	c := a.cfg()
	l := []string{}
	for _, x := range a.srv.listening() {
		if h, _, err := net.SplitHostPort(x); err == nil {
			l = append(l, h)
		}
	}
	return map[string]any{"version": "NetMonitor", "language": "en", "dns_addresses": l, "dns_port": 53, "http_port": c.Api.Port, "protection_enabled": c.On && c.Filter && !c.paused(time.Now()), "protection_disabled_duration": apiLeft(c, time.Now()), "dhcp_available": false, "running": len(l) > 0}
}
func apiLeft(c *Config, now time.Time) int64 { return max(c.PauseUntil-now.UnixMilli(), 0) }

// apiStats: 24 Werte, je Stunde einer. Eine Stunde sind vier Punkte der Zusammenfassung.
func apiStats(s *Summary) map[string]any {
	all, bad := make([]int, 24), make([]int, 24)
	for i, p := range s.Points {
		h := min(i*24/len(s.Points), 23)
		all[h] += p[0] + p[1]
		bad[h] += p[1]
	}
	names := func(l []top, n func(top) int) []map[string]int {
		r := []map[string]int{}
		for _, t := range l {
			r = append(r, map[string]int{t.Name: n(t)})
		}
		return r
	}
	none := make([]int, 24)
	return map[string]any{
		"time_units": "hours", "dns_queries": all, "blocked_filtering": bad, "replaced_safebrowsing": none, "replaced_parental": none,
		"num_dns_queries": s.Sum.Total, "num_blocked_filtering": s.Sum.Blocked, "num_replaced_safebrowsing": 0, "num_replaced_safesearch": 0, "num_replaced_parental": 0,
		"avg_processing_time": s.Mean / 1000, // Sekunden
		"top_queried_domains": names(s.Top, func(t top) int { return t.N - t.Blocked }), "top_blocked_domains": names(s.TopBad, func(t top) int { return t.Blocked }), "top_clients": []map[string]int{},
	}
}

type apiFilter struct {
	URL     string `json:"url"`
	Name    string `json:"name"`
	Updated string `json:"last_updated,omitempty"`
	ID      int    `json:"id"`
	Rules   int    `json:"rules_count"`
	On      bool   `json:"enabled"`
}

func (a *App) apiFilters() map[string]any {
	c := a.cfg()
	block, allow := []apiFilter{}, []apiFilter{}
	rows, _ := a.lists.rows()
	for i, r := range rows {
		if r.Classify { // ordnet nur ein, sperrt nichts
			continue
		}
		f := apiFilter{URL: r.URL, Name: r.Name, ID: i + 1, Rules: r.Share, On: r.On} // Dashboards addieren die Listen; Doppelte dürfen darum nur einmal zählen
		if r.Allow {
			f.Rules = r.Used
		}
		if r.Updated > 0 {
			f.Updated = time.UnixMilli(r.Updated).UTC().Format(time.RFC3339)
		}
		if r.Allow {
			allow = append(allow, f)
		} else {
			block = append(block, f)
		}
	}
	return map[string]any{"enabled": c.Filter, "interval": c.UpdateHours, "filters": block, "whitelist_filters": allow, "user_rules": []string{}}
}

// apiProtect pausiert das Blockieren oder setzt es fort. DNS läuft weiter; Windows wird von hier aus nie umgestellt.
func (a *App) apiProtect(w http.ResponseWriter, r *http.Request) {
	if t, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); !strings.EqualFold(strings.TrimSpace(t), "application/json") { // hält Formulare fremder Webseiten ab
		http.Error(w, "content type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	var d struct {
		Enabled  *bool   `json:"enabled"`
		Duration float64 `json:"duration"` // Millisekunden, 0 = bis auf Weiteres
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&d); err != nil || d.Enabled == nil || d.Duration < 0 || d.Duration > float64(apiMax.Milliseconds()) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if *d.Enabled && !a.cfg().On {
		http.Error(w, "DNS protection is switched off in NetMonitor", http.StatusConflict)
		return
	}
	if err := a.change(func(n *Config) error {
		switch {
		case *d.Enabled:
			n.Filter, n.PauseUntil = true, 0
		case d.Duration > 0:
			n.PauseUntil = time.Now().UnixMilli() + int64(math.Ceil(d.Duration))
		default:
			n.PauseUntil = -1
		}
		return nil
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w, "OK\n")
}
