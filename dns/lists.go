package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const hagezi = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/"

// Mitgelieferte Quellen. Keine ist von selbst an; die Profile schalten sie auf Wunsch.
const wallList = "admiral" // Server des Erkennungsdienstes Admiral; ohne sie erscheint seine Meldung nicht

var builtinLists = []List{
	{ID: "hagezi-light", Name: "HaGeZi Multi Light", URL: hagezi + "light.txt", Category: "other"},
	{ID: "hagezi-normal", Name: "HaGeZi Multi Normal", URL: hagezi + "multi.txt", Category: "other"},
	{ID: "hagezi-pro", Name: "HaGeZi Multi Pro", URL: hagezi + "pro.txt", Category: "other"},
	{ID: "hagezi-tif", Name: "HaGeZi Threat Intelligence Feeds", URL: hagezi + "tif.txt", Category: "malware"},
	{ID: "hagezi-tif-medium", Name: "HaGeZi Threat Intelligence Feeds Medium", URL: hagezi + "tif.medium.txt", Category: "malware"},
	{ID: "hagezi-windows", Name: "HaGeZi Windows/Office Tracker", URL: hagezi + "native.winoffice.txt", Category: "telemetry"},
	{ID: "oisd-small", Name: "OISD Small", URL: "https://small.oisd.nl/", Category: "ads"},
	{ID: "oisd-big", Name: "OISD Big", URL: "https://big.oisd.nl/", Category: "other"},
	{ID: "stevenblack", Name: "StevenBlack Hosts", URL: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", Category: "other"},
	{ID: "adguard", Name: "AdGuard DNS Filter", URL: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", Category: "other"},
	{ID: wallList, Name: "GetAdmiral (Anti-Adblock)", URL: "https://raw.githubusercontent.com/LanikSJ/ubo-filters/main/filters/getadmiral-domains.txt", Category: "ads"},
	{ID: "kind-ads", Name: "AdGuard Ads (Firebog)", URL: "https://v.firebog.net/hosts/AdguardDNS.txt", Category: "ads"},
	{ID: "kind-tracking", Name: "EasyPrivacy (Firebog)", URL: "https://v.firebog.net/hosts/Easyprivacy.txt", Category: "tracking"},
}
var profiles = map[string][]string{
	"light":  {"hagezi-light", "hagezi-windows", wallList, "kind-ads", "kind-tracking"},
	"normal": {"hagezi-normal", "hagezi-tif-medium", "hagezi-windows", wallList, "kind-ads", "kind-tracking"},
	"pro":    {"hagezi-pro", "hagezi-tif", "hagezi-windows", wallList, "kind-ads", "kind-tracking"},
}

// applyProfile schaltet nur die mitgelieferten Quellen um; eigene Listen bleiben, wie sie sind.
func (c *Config) applyProfile(p string) {
	c.Profile = p
	want := map[string]bool{}
	for _, id := range profiles[p] {
		want[id] = true
	}
	for _, b := range builtinLists {
		found := false
		for i := range c.Lists {
			if c.Lists[i].ID == b.ID {
				c.Lists[i].On, found = want[b.ID], true
			} else if want[b.ID] && c.list(b.ID) == nil && c.Lists[i].is(b) {
				c.Lists[i].On, found = true, true // selbst eingetragen: nicht noch einmal
			}
		}
		if !found && want[b.ID] {
			b.On = true
			c.Lists = append(c.Lists, b)
		}
	}
}

// listKey macht verschiedene Schreibweisen einer Adresse gleich, wie key in src/listcatalog.h.
func listKey(s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	h, p := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www."), strings.TrimRight(u.Path, "/")
	x := strings.FieldsFunc(p, func(r rune) bool { return r == '/' })
	at := func(i int) string {
		if i < len(x) {
			return x[i]
		}
		return ""
	}
	from := 0
	switch {
	case h == "raw.githubusercontent.com":
		if from = 3; at(2) == "refs" {
			from = 5
		}
	case h == "github.com" && (at(2) == "raw" || at(2) == "blob"):
		if from = 4; at(3) == "refs" {
			from = 6
		}
	case h == "cdn.jsdelivr.net" && at(0) == "gh" && len(x) > 3:
		x = x[1:]
		x[1], _, _ = strings.Cut(x[1], "@")
		from = 2
	}
	if from > 0 && len(x) > from {
		return "github:" + strings.ToLower(x[0]+"/"+x[1]) + "/" + strings.Join(x[from:], "/")
	}
	if q := u.Port(); q != "" && q != "443" && q != "80" {
		h += ":" + q
	}
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	return h + p
}

// mirrors: dieselben Listen im Verzeichnis von AdGuard Home.
var mirrors = map[string]string{"adguard": "1", "oisd-small": "5", "oisd-big": "27", "stevenblack": "33", "hagezi-normal": "34", "hagezi-pro": "48", "hagezi-tif": "44", "hagezi-windows": "63"}

// is: l ist die mitgelieferte Liste b unter eigenem Eintrag und auf derselben Seite.
func (l *List) is(b List) bool {
	k := listKey(l.URL)
	return k != "" && l.Allow == b.Allow && (k == listKey(b.URL) || mirrors[b.ID] != "" && k == "adguardteam.github.io/HostlistsRegistry/assets/filter_"+mirrors[b.ID]+".txt")
}

type listMeta struct {
	ETag     string `json:"etag,omitempty"`
	Modified string `json:"modified,omitempty"`
	Hash     string `json:"hash,omitempty"`
	URL      string `json:"url,omitempty"`
	Size     int    `json:"size"`
	Rules    int    `json:"rules,omitempty"`
	Updated  int64  `json:"updated"` // zuletzt erfolgreich geprüft
	Changed  int64  `json:"changed"`
	Next     int64  `json:"next"`
	Fails    int    `json:"fails"`
	Error    string `json:"error,omitempty"`
}
type Lists struct {
	dir      string
	mu       sync.Mutex
	meta     map[string]*listMeta
	busy     map[string]bool
	client   *http.Client
	cur      atomic.Pointer[Filter]
	ready    atomic.Bool  // gültiger, vollständig aufgebauter Filterstand
	failure  atomic.Value // sicherer Fehlercode für den Zustand
	built    atomic.Bool
	trusted  atomic.Bool // Listenmanifest wurde mit dem Dienstkonto authentifiziert
	base     *Filter     // ohne eigene Regeln
	build    sync.Mutex
	updateMu sync.Mutex
	wake     chan struct{}
	hits     *Hits
	config   func() *Config
	change   func()
	open     bool // nur Tests: auch der eigene PC und http
}

const maxList = 80 << 20

func newLists(dir string, dial func(ctx context.Context, network, addr string) (net.Conn, error), config func() *Config, hits *Hits, change func()) *Lists {
	l := &Lists{dir: filepath.Join(dir, "lists"), meta: map[string]*listMeta{}, busy: map[string]bool{}, wake: make(chan struct{}, 1), hits: hits, config: config, change: change}
	_ = os.MkdirAll(l.dir, 0o700)
	if ok, _ := get(filepath.Join(l.dir, "meta"+ext), kindMeta, &l.meta, nil); !ok {
		_ = json.Unmarshal(legacy(dir, "lists/meta.json"), &l.meta)
	}
	if l.meta == nil {
		l.meta = map[string]*listMeta{}
	}
	l.trusted.Store(l.verifyManifest())
	l.failure.Store("")
	if !l.trusted.Load() {
		l.failure.Store("integrity")
	}
	for _, m := range l.meta { // nach einem Neustart gleich noch einmal versuchen; eine neue Fassung liest vielleicht mehr
		if m != nil && m.Error != "" {
			m.Next, m.Fails = 0, 0
		}
	}
	l.client = &http.Client{Timeout: 3 * time.Minute, Transport: &http.Transport{DialContext: dial, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 30 * time.Second, IdleConnTimeout: 30 * time.Second, ForceAttemptHTTP2: true},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > 3 || (r.URL.Scheme != "https" && !l.open) {
				return errors.New("redirect")
			}
			return nil
		}}
	l.base = newFilter()
	l.base.finish()
	l.cur.Store(l.base.withRules(nil, hits.of))
	l.ready.Store(true) // vor dem ersten Listener setzt rebuild den tatsächlichen Zustand
	return l
}

// publicOnly verhindert, dass eine Liste oder Weiterleitung ins Heimnetz greift.
func publicOnly(_, addr string, _ syscall.RawConn) error {
	a, err := netip.ParseAddrPort(addr)
	if err != nil || !public(a.Addr()) {
		return errors.New("address not public: " + addr)
	}
	return nil
}
func public(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a) && !netip.MustParsePrefix("0.0.0.0/8").Contains(a)
}
func (l *Lists) file(id string) string { return filepath.Join(l.dir, id+".txt") }
func (l *Lists) save() {
	if !l.trusted.Load() {
		return
	}
	if err := put(filepath.Join(l.dir, "meta"+ext), kindMeta, l.meta); err == nil {
		err = l.sealManifest()
		if err == nil {
			return
		}
	}
	l.trusted.Store(false)
	l.ready.Store(false)
	l.failure.Store("integrity")
}

// validate liest eine Liste probeweise; eine leere oder überwiegend unlesbare gilt nie als Erfolg.
func validate(b []byte, allow bool) (listStat, error) {
	head := strings.ToLower(string(bytes.TrimSpace(b[:min(len(b), 512)])))
	if strings.HasPrefix(head, "<!doctype") || strings.HasPrefix(head, "<html") || strings.HasPrefix(head, "{") {
		return listStat{}, errors.New("not a list")
	}
	f := newFilter()
	if err := f.load(List{ID: "x", Allow: allow}, bytes.NewReader(b)); err != nil {
		return listStat{}, err
	}
	s := f.stats[0]
	if s.Used == 0 {
		return s, errors.New("no rules")
	}
	if s.Invalid > s.Used+s.Repeated+20 {
		return s, errors.New("mostly invalid")
	}
	return s, nil
}

// fetch lädt eine Liste, prüft sie und tauscht sie erst dann aus. Zurück kommt, ob sich etwas geändert hat.
func (l *Lists) fetch(ctx context.Context, li List) (bool, error) {
	l.mu.Lock()
	m := l.meta[li.ID]
	if m == nil {
		m = &listMeta{}
		l.meta[li.ID] = m
	}
	old := *m
	l.mu.Unlock()
	_, miss := os.Stat(l.file(li.ID))
	newRules := old.Rules
	changed, size, etag, mod, sum, err := func() (bool, int, string, string, string, error) {
		q, err := http.NewRequestWithContext(ctx, "GET", li.URL, nil)
		if err != nil {
			return false, 0, "", "", "", err
		}
		q.Header.Set("User-Agent", "NetMonitor")
		if old.URL == li.URL && miss == nil {
			if old.ETag != "" {
				q.Header.Set("If-None-Match", old.ETag)
			}
			if old.Modified != "" {
				q.Header.Set("If-Modified-Since", old.Modified)
			}
		}
		r, err := l.client.Do(q)
		if err != nil {
			return false, 0, "", "", "", err
		}
		defer r.Body.Close()
		if r.StatusCode == http.StatusNotModified && miss == nil {
			return false, old.Size, old.ETag, old.Modified, old.Hash, nil
		}
		if r.StatusCode != http.StatusOK {
			return false, 0, "", "", "", errors.New(r.Status)
		}
		if r.ContentLength > maxList {
			return false, 0, "", "", "", errors.New("too large")
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, maxList+1))
		if err != nil {
			return false, 0, "", "", "", err
		}
		if len(b) > maxList {
			return false, 0, "", "", "", errors.New("too large")
		}
		stat, err := validate(b, li.Allow)
		if err != nil {
			return false, 0, "", "", "", err
		}
		newRules = stat.Used
		if old.Rules >= 100 && stat.Used*2 < old.Rules {
			return false, 0, "", "", "", errors.New("unexpected rule loss")
		}
		h := sha256.Sum256(b)
		s := hex.EncodeToString(h[:])
		if s == old.Hash && miss == nil {
			return false, len(b), r.Header.Get("ETag"), r.Header.Get("Last-Modified"), s, nil
		}
		return true, len(b), r.Header.Get("ETag"), r.Header.Get("Last-Modified"), s, writeFile(l.file(li.ID), b)
	}()
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	hours := max(l.config().UpdateHours, 1)
	if err != nil { // der letzte gute Stand bleibt; nach Fehlern in wachsendem Abstand
		m.Fails++
		m.Error = err.Error()
		m.Next = now.Add(min(time.Duration(m.Fails)*30*time.Minute, time.Duration(hours)*time.Hour)).UnixMilli()
	} else {
		*m = listMeta{ETag: etag, Modified: mod, Hash: sum, URL: li.URL, Size: size, Rules: newRules, Updated: now.UnixMilli(), Changed: old.Changed}
		if changed {
			m.Changed = m.Updated
		}
		m.Next = now.Add(time.Duration(hours)*time.Hour + time.Duration(rand.IntN(60*60))*time.Second).UnixMilli()
	}
	l.save()
	return changed, err
}

// importText nimmt eine eingefügte oder aus einer Datei gelesene Liste an.
func (l *Lists) importText(id, text string, allow bool) (listStat, error) {
	if len(text) > maxList {
		return listStat{}, fail("list", "too large")
	}
	s, err := validate([]byte(text), allow)
	if err != nil {
		return s, fail("list", err)
	}
	if err = writeFile(l.file(id), []byte(text)); err != nil {
		return s, fail("write", err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now().UnixMilli()
	sum := sha256.Sum256([]byte(text))
	l.meta[id] = &listMeta{Size: len(text), Hash: hex.EncodeToString(sum[:]), Rules: s.Used, Updated: now, Changed: now}
	l.save()
	return s, nil
}

// moved: Hat eine Liste eine neue Adresse, gilt der alte Termin nicht mehr; sie wird gleich geladen.
func (l *Lists) moved(old, now []List) {
	was := map[string]string{}
	for _, x := range old {
		was[x.ID] = x.URL
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, x := range now {
		if u, had := was[x.ID]; had && u != x.URL && l.meta[x.ID] != nil {
			m := l.meta[x.ID]
			m.Next, m.Fails, m.Error = 0, 0, ""
		}
	}
}

// bytes ist die Größe aller eingeschalteten Listen auf der Platte.
func (l *Lists) bytes() (n int64) {
	for _, li := range l.config().Lists {
		if i, err := os.Stat(l.file(li.ID)); err == nil && li.On {
			n += i.Size()
		}
	}
	return
}

// rebuild baut den Filter aus den Dateien neu und tauscht ihn in einem Zug aus.
func (l *Lists) rebuild() {
	l.build.Lock()
	defer l.build.Unlock()
	c := l.config()
	if !l.trusted.Load() {
		l.ready.Store(false)
		l.failure.Store("integrity")
		return
	}
	if !l.built.Load() {
		if f := l.loadIndex(c); f != nil {
			l.install(c, f)
			return
		}
	}
	f := newFilter()
	valid := true
	for _, li := range c.Lists {
		if !li.On {
			continue
		}
		h, err := os.Open(l.file(li.ID))
		if err != nil {
			valid = false
			continue
		}
		info, err := h.Stat()
		if err != nil || info.Size() > maxList {
			valid = false
			h.Close()
			continue
		}
		digest := sha256.New()
		if err = f.load(li, io.TeeReader(h, digest)); err != nil {
			valid = false
		}
		st := f.stats[len(f.stats)-1]
		if st.Used == 0 || st.Invalid > st.Used+st.Repeated+20 {
			valid = false
		}
		l.mu.Lock()
		meta := l.meta[li.ID]
		if meta != nil && meta.Hash != "" && (meta.Hash != hex.EncodeToString(digest.Sum(nil)) || meta.Size != int(info.Size())) {
			valid = false
		}
		l.mu.Unlock()
		h.Close()
	}
	if !valid {
		if !l.built.Load() {
			l.ready.Store(false)
			l.failure.Store("list")
		}
		return // der letzte vollständige Stand bleibt aktiv
	}
	f.finish()
	_ = l.saveIndex(c, f) // ein nicht schreibbarer Index darf keinen gültigen Filter verhindern
	l.install(c, f)
}

func (l *Lists) install(c *Config, f *Filter) {
	l.base = f
	l.cur.Store(f.withRules(c.Rules, l.hits.of).withOwn(c.Own, c.BlockMode == "default").withWalls(c.Walls))
	l.built.Store(true)
	l.ready.Store(true)
	l.failure.Store("")
	l.change()
}

// rules übernimmt nur geänderte eigene Regeln.
func (l *Lists) rules() {
	l.build.Lock()
	defer l.build.Unlock()
	c := l.config()
	l.cur.Store(l.base.withRules(c.Rules, l.hits.of).withOwn(c.Own, c.BlockMode == "default").withWalls(c.Walls))
	l.change()
}

// update lädt, was fällig ist; ids erzwingt bestimmte Listen, all alle eingeschalteten.
func (l *Lists) update(ctx context.Context, ids map[string]bool, all bool) {
	l.updateMu.Lock()
	defer l.updateMu.Unlock()
	if !l.trusted.Load() {
		return
	}
	c := l.config()
	now := time.Now().UnixMilli()
	any := false
	for _, li := range c.Lists {
		if li.URL == "" {
			continue
		}
		l.mu.Lock()
		m := l.meta[li.ID]
		_, miss := os.Stat(l.file(li.ID))
		due := li.On && (m == nil || (miss != nil && m.Next <= now) || m.URL != li.URL && (m.Fails == 0 || m.Next <= now) || (c.UpdateHours > 0 && m.Next <= now))
		go4it := (due || ids[li.ID] || all && li.On) && !l.busy[li.ID]
		if go4it {
			l.busy[li.ID] = true
		}
		l.mu.Unlock()
		if !go4it {
			continue
		}
		changed, _ := l.fetch(ctx, li)
		l.mu.Lock()
		delete(l.busy, li.ID)
		l.mu.Unlock()
		any = any || changed && li.On
		if ctx.Err() != nil {
			return
		}
	}
	if any {
		l.rebuild()
	}
	l.clean()
}

// clean entfernt Dateien gelöschter Listen.
// recover obtains every remote list afresh and validates local imports before
// establishing a new DPAPI trust record. Only explicit local IPC may call it.
func (l *Lists) recover(ctx context.Context) error {
	l.updateMu.Lock()
	defer l.updateMu.Unlock()
	c := l.config()
	l.mu.Lock()
	previous := l.meta
	l.meta = map[string]*listMeta{}
	l.mu.Unlock()
	keep := false
	defer func() {
		if !keep {
			l.mu.Lock()
			l.meta = previous
			l.mu.Unlock()
		}
	}()
	for _, li := range c.Lists {
		if !li.On {
			continue
		}
		if li.URL != "" {
			if _, err := l.fetch(ctx, li); err != nil {
				return err
			}
			continue
		}
		b, err := os.ReadFile(l.file(li.ID))
		if err != nil || len(b) > maxList {
			return errors.New("local list unavailable")
		}
		st, err := validate(b, li.Allow)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(b)
		now := time.Now().UnixMilli()
		l.meta[li.ID] = &listMeta{Hash: hex.EncodeToString(digest[:]), Size: len(b), Rules: st.Used, Updated: now, Changed: now}
	}
	l.mu.Lock()
	l.trusted.Store(true)
	l.save()
	trusted := l.trusted.Load()
	l.mu.Unlock()
	if !trusted {
		return errors.New("could not protect list manifest")
	}
	keep = true
	l.rebuild()
	if !l.ready.Load() {
		return errors.New("filter still unavailable")
	}
	return nil
}

func (l *Lists) clean() {
	keep := map[string]bool{}
	for _, li := range l.config().Lists {
		keep[li.ID] = true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for id := range l.meta {
		if !keep[id] && !l.busy[id] {
			delete(l.meta, id)
			os.Remove(l.file(id))
			n++
		}
	}
	if n > 0 {
		l.save()
	}
}
func (l *Lists) run(ctx context.Context) {
	t := time.NewTimer(5 * time.Second)
	for {
		select {
		case <-ctx.Done():
			return
		case <-l.wake:
		case <-t.C:
		}
		l.update(ctx, nil, false)
		t.Reset(5 * time.Minute)
	}
}
func (l *Lists) poke() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

type listRow struct {
	List
	listStat
	Size    int    `json:"size"`
	Updated int64  `json:"updated"`
	Next    int64  `json:"next"`
	Error   string `json:"error,omitempty"`
	Busy    bool   `json:"busy"`
	Loaded  bool   `json:"loaded"`
	Builtin bool   `json:"builtin"`
}

func (l *Lists) rows() (r []listRow, last int64) {
	f := l.cur.Load()
	st := map[string]listStat{}
	for i, x := range f.lists {
		st[x.ID] = f.stats[i]
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	r = []listRow{}
	c := l.config()
	for _, li := range c.Lists {
		o := listRow{List: li, listStat: st[li.ID], Busy: l.busy[li.ID]}
		_, o.Loaded = st[li.ID]
		for _, b := range builtinLists {
			o.Builtin = o.Builtin || b.ID == li.ID
		}
		if m := l.meta[li.ID]; m != nil {
			o.Size, o.Updated, o.Error = m.Size, m.Updated, m.Error
			if li.On && li.URL != "" && c.UpdateHours > 0 {
				o.Next = m.Next
			}
			if li.On && li.URL != "" {
				last = max(last, m.Updated)
			}
		}
		r = append(r, o)
	}
	return
}
