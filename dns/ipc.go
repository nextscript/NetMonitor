package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const Version = "1"

// testName akzeptiert einen DNS-Namen oder einen HTTP(S)-Link, ohne den Link abzurufen.
func testName(input string) string {
	s := strings.TrimSpace(input)
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return ""
		}
		return normal(u.Hostname())
	}
	return normal(s)
}

func (a *App) testResult(n string, f *Filter) map[string]any {
	c := a.cfg()
	now := time.Now()
	active := c.On && c.Filter && a.lists.ready.Load() && !c.paused(now)
	v, only := Verdict{}, ""
	var m *dns.Msg
	to, rule := "", ""
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS} {
		q := askOf(n, t, "")
		v = f.Decide(q, now)
		m, to, rule = rewrite(c, f, q, true)
		if v.Reason != "" || m != nil || to != "" {
			if t != dns.TypeA {
				only = dns.TypeToString[t]
			}
			break
		}
	}
	if x, ok := strict(c, n, true, func() Verdict { return v }); ok {
		v = x
	}
	_, local := a.srv.localServers(c, n)
	return map[string]any{"name": n, "verdict": v, "rewrite": m != nil || to != "", "target": to, "answer": rule, "only": only, "local": local, "active": active}
}

type request struct {
	ID   int64           `json:"id"`
	Cmd  string          `json:"cmd"`
	Data json.RawMessage `json:"data"`
}
type response struct {
	ID     int64  `json:"id"`
	OK     bool   `json:"ok"`
	Code   string `json:"code,omitempty"`
	Detail string `json:"detail,omitempty"`
	Path   string `json:"path,omitempty"`
	Result any    `json:"result,omitempty"`
}

// serveIPC: eine Zeile je Nachricht; Antworten tragen die Nummer der Frage und dürfen sich überholen.
func (a *App) serveIPC(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			if a.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(200 * time.Millisecond)
			continue
		}
		go func() {
			defer c.Close()
			var mu sync.Mutex
			sc := bufio.NewScanner(c)
			sc.Buffer(make([]byte, 64<<10), 2*maxList)
			slots := make(chan struct{}, 16)
			for sc.Scan() {
				var q request
				if json.Unmarshal(sc.Bytes(), &q) != nil {
					return
				}
				slots <- struct{}{}
				go func() {
					defer func() { <-slots }()
					r := response{ID: q.ID}
					v, err := a.command(q)
					var f *Fail
					if errors.As(err, &f) {
						r.Code, r.Detail, r.Path = f.Code, f.Detail, f.Path
					} else if err != nil {
						r.Code, r.Detail = "error", err.Error()
					} else {
						r.OK, r.Result = true, v
					}
					b, _ := json.Marshal(r)
					mu.Lock()
					defer mu.Unlock()
					_ = c.SetWriteDeadline(time.Now().Add(20 * time.Second))
					_, _ = c.Write(append(b, '\n'))
				}()
			}
		}()
	}
}

func (a *App) command(q request) (any, error) {
	in := func(v any) error {
		if len(q.Data) == 0 {
			return nil
		}
		if err := json.Unmarshal(q.Data, v); err != nil {
			return fail("request", err)
		}
		return nil
	}
	ctx, stop := context.WithTimeout(a.ctx, 5*time.Minute)
	defer stop()
	switch q.Cmd {
	case "status":
		return a.status(), nil
	case "config.get":
		return a.shown(), nil
	case "api.set": // Schnittstelle für Dashboards
		var d apiWish
		if err := in(&d); err != nil {
			return nil, err
		}
		err := a.setAPI(d)
		return a.status(), err
	case "api.tls.set": // Zertifikat und Schlüssel nur über die lokale Verwaltungs-Pipe
		var d struct {
			Cert string `json:"cert"`
			Key  string `json:"key"`
		}
		if err := in(&d); err != nil {
			return nil, err
		}
		fingerprint, err := a.importAPITLS(d.Cert, d.Key)
		if err != nil {
			return nil, err
		}
		return map[string]string{"fingerprint": fingerprint}, nil
	case "api.clientca.set":
		var d struct {
			Cert string `json:"cert"`
		}
		if err := in(&d); err != nil {
			return nil, err
		}
		fingerprint, err := a.importAPIClientCA(d.Cert)
		if err != nil {
			return nil, err
		}
		return map[string]string{"fingerprint": fingerprint}, nil
	case "api.token.create":
		var d struct {
			Name string `json:"name"`
			Role string `json:"role"`
		}
		if err := in(&d); err != nil {
			return nil, err
		}
		return a.createAPIToken(d.Name, d.Role)
	case "api.token.revoke":
		var d struct {
			ID string `json:"id"`
		}
		if err := in(&d); err != nil {
			return nil, err
		}
		if err := a.revokeAPIToken(d.ID); err != nil {
			return nil, err
		}
		return a.status(), nil
	case "config.set": // nur genannte Felder; version schützt vor dem Überschreiben fremder Änderungen
		var d struct {
			Version uint64          `json:"version"`
			Patch   json.RawMessage `json:"patch"`
		}
		if err := in(&d); err != nil {
			return nil, err
		}
		err := a.change(func(n *Config) error {
			if d.Version != 0 && d.Version != n.Version {
				return fail("version", n.Version)
			}
			on, schema, api := n.On, n.Schema, n.Api
			var p map[string]json.RawMessage
			if json.Unmarshal(d.Patch, &p) != nil {
				return fail("request", "patch")
			}
			if s, ok := p["schema"]; ok && string(s) != "1" {
				return fail("schema", string(s))
			}
			for k, dst := range map[string]any{"upstreams": &n.Upstreams, "lists": &n.Lists, "rules": &n.Rules, "rewrites": &n.Rewrites, "zones": &n.Zones, "adapters": &n.Adapters, "lanAdapters": &n.LanAdapters} { // Listen ersetzen statt überlagern
				if v, ok := p[k]; ok {
					switch x := dst.(type) {
					case *[]Upstream:
						*x = nil
					case *[]List:
						*x = nil
					case *[]Rule:
						*x = nil
					case *[]Rewrite:
						*x = nil
					case *[]Zone:
						*x = nil
					case *[]string:
						*x = nil
					}
					if err := json.Unmarshal(v, dst); err != nil {
						return fail("request", err)
					}
					delete(p, k)
				}
			}
			b, _ := json.Marshal(p)
			if err := json.Unmarshal(b, n); err != nil {
				return fail("request", err)
			}
			n.On, n.Schema, n.Api = on, schema, api // dafür gibt es activate, deactivate und api.set
			return nil
		})
		return a.shown(), err
	case "profile":
		var d struct{ Profile string }
		if err := in(&d); err != nil {
			return nil, err
		}
		err := a.change(func(n *Config) error { n.applyProfile(d.Profile); return nil })
		return a.shown(), err
	case "activate":
		err := a.activate()
		return a.status(), err
	case "deactivate":
		err := a.deactivate()
		return a.status(), err
	case "pause": // Minuten; 0 = weiter, -1 = bis auf Weiteres
		var d struct{ Minutes int }
		if err := in(&d); err != nil {
			return nil, err
		}
		err := a.change(func(n *Config) error {
			n.PauseUntil = 0
			if d.Minutes < 0 {
				n.PauseUntil = -1
			} else if d.Minutes > 0 {
				n.PauseUntil = time.Now().Add(time.Duration(d.Minutes) * time.Minute).UnixMilli()
			}
			return nil
		})
		return a.status(), err
	case "lists":
		r, _ := a.lists.rows()
		return r, nil
	case "lists.update":
		var d struct{ IDs []string }
		if err := in(&d); err != nil {
			return nil, err
		}
		ids := map[string]bool{}
		for _, i := range d.IDs {
			ids[i] = true
		}
		if !a.lists.trusted.Load() {
			if err := a.lists.recover(ctx); err != nil {
				return nil, fail("list", err)
			}
		} else {
			a.lists.update(ctx, ids, len(ids) == 0)
		}
		r, _ := a.lists.rows()
		return r, nil
	case "lists.import":
		var d struct {
			ID, Name, Category, Text string // ID: diese eingefügte Liste ersetzen
			Allow                    bool
		}
		if err := in(&d); err != nil {
			return nil, err
		}
		id := d.ID
		if id == "" {
			id = "own-" + randomID()
		} else if li := a.cfg().list(id); li == nil || li.URL != "" {
			return nil, fail("list", id)
		}
		text := func(s string) string { return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")) }
		for _, li := range a.cfg().Lists { // dieselben Regeln stehen schon in einer anderen eingefügten Liste
			if li.URL != "" || li.ID == id {
				continue
			}
			if b, err := os.ReadFile(a.lists.file(li.ID)); err == nil && text(string(b)) == text(d.Text) {
				return nil, fail("duplicate", li.Name)
			}
		}
		s, err := a.lists.importText(id, d.Text, d.Allow)
		if err != nil {
			return nil, err
		}
		if err = a.change(func(n *Config) error {
			if li := n.list(id); li != nil {
				li.Name, li.Category, li.Allow = d.Name, d.Category, d.Allow
				return nil
			}
			n.Lists = append(n.Lists, List{ID: id, Name: d.Name, Category: d.Category, Allow: d.Allow, On: true})
			return nil
		}); err != nil {
			a.lists.clean()
		} else if d.ID != "" {
			a.lists.rebuild() // neuer Inhalt, auch wenn der Name gleich blieb
		}
		return s, err
	case "lists.text": // Inhalt einer eingefügten Liste, zum Bearbeiten
		var d struct{ ID string }
		if err := in(&d); err != nil {
			return nil, err
		}
		if li := a.cfg().list(d.ID); li == nil || li.URL != "" {
			return nil, fail("list", d.ID)
		}
		b, err := os.ReadFile(a.lists.file(d.ID))
		if err != nil {
			return nil, fail("list", err)
		}
		if len(b) > 1<<20 {
			return map[string]any{"big": true}, nil
		}
		return map[string]any{"text": string(b)}, nil
	case "test": // für ältere Clients; die Oberfläche verwendet nur noch lists.find
		var d struct{ Name string }
		if err := in(&d); err != nil {
			return nil, err
		}
		n := testName(d.Name)
		if n == "" {
			return nil, fail("rule", d.Name)
		}
		return a.testResult(n, a.lists.cur.Load()), nil
	case "lists.find":
		var d struct{ Name string }
		if err := in(&d); err != nil {
			return nil, err
		}
		n := testName(d.Name)
		if n == "" {
			return nil, fail("rule", d.Name)
		}
		f := a.lists.cur.Load()
		result := a.testResult(n, f)
		result["matches"] = f.findLists(n)
		result["filterReady"] = a.lists.ready.Load()
		result["filterError"] = a.lists.failure.Load().(string)
		return result, nil
	case "old.clean": // auf Wunsch: alte JSON-Dateien nach der Umstellung löschen
		if err := cleanOld(a.dir); err != nil {
			return nil, fail("write", err)
		}
		a.old.Store(0)
		return a.status(), nil
	case "own.check": // eigene Regeln prüfen, ohne sie zu speichern
		var d struct{ Text string }
		if err := in(&d); err != nil {
			return nil, err
		}
		if len(d.Text) > maxOwn {
			return nil, fail("own", "")
		}
		o := parseOwn(d.Text)
		return map[string]any{"rules": o.Rules, "bad": o.Bad[:min(len(o.Bad), 500)], "count": len(o.Bad)}, nil
	case "log":
		var d Query
		if err := in(&d); err != nil {
			return nil, err
		}
		d.Limit = min(max(d.Limit, 1), 1000)
		r, n := a.store.find(d)
		return map[string]any{"rows": r, "total": n}, nil
	case "log.clear":
		var d struct{ Counters bool }
		if err := in(&d); err != nil {
			return nil, err
		}
		a.store.clear(d.Counters)
		return true, nil
	case "stats":
		var d struct{ Hours int }
		if err := in(&d); err != nil {
			return nil, err
		}
		return a.store.summary(d.Hours, time.Now()), nil
	case "hits":
		return a.hits.all(), nil
	case "cache":
		var d struct {
			Text  string
			Limit int
		}
		if err := in(&d); err != nil {
			return nil, err
		}
		r, n := a.srv.cache.list(d.Text, min(max(d.Limit, 1), 2000), time.Now())
		return map[string]any{"rows": r, "total": n}, nil
	case "cache.flush":
		var d struct{ Name string }
		if err := in(&d); err != nil {
			return nil, err
		}
		n := a.srv.cache.flush(normal(d.Name))
		if !a.dry {
			flushWindows()
		}
		return n, nil
	case "strict": // Adressen für die Firewall
		return strictAddrs(), nil
	case "providers":
		return map[string]any{"list": providers, "catalog": a.catalog.Load()}, nil
	case "catalog.update":
		err := a.updateCatalog(ctx)
		return a.catalog.Load(), err
	case "bench":
		var d struct{ List []Upstream }
		if err := in(&d); err != nil {
			return nil, err
		}
		if len(d.List) > 40 {
			d.List = d.List[:40]
		}
		r := make([]benchRow, len(d.List))
		sem := make(chan struct{}, 3)
		var wg sync.WaitGroup
		for i, u := range d.List {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				if err := u.check(); err != nil {
					r[i] = benchRow{ID: u.ID, Cold: -1, Warm: -1, Fails: 1, Detail: safeReason(err)}
					return
				}
				r[i] = a.res.bench(ctx, u)
			}()
		}
		wg.Wait()
		return r, nil
	case "check":
		var d struct{ ID string }
		if err := in(&d); err != nil {
			return nil, err
		}
		return a.res.check(ctx, d.ID), nil
	case "adapters":
		return a.net.Load().list, nil
	case "restart": // Verbindungen neu aufbauen, Empfänger neu öffnen
		a.mu.Lock()
		defer a.mu.Unlock()
		a.res.apply(a.cfg(), true)
		a.srv.cache.flush("")
		if a.cfg().On {
			a.srv.stop()
			if err := a.open(); err != nil {
				_ = a.sw.restore()
				return a.status(), err
			}
			if !a.dry {
				if err := a.sw.apply(a.cfg().Adapters, a.v4, a.v6, false); err != nil {
					return a.status(), fail("adapter", err)
				}
			}
		}
		return a.status(), nil
	case "autostart":
		var d struct{ On bool }
		if err := in(&d); err != nil {
			return nil, err
		}
		return true, setAutostart(d.On)
	}
	return nil, fail("request", q.Cmd)
}

type Status struct {
	Version               string    `json:"version"`
	Config                uint64    `json:"config"`
	On                    bool      `json:"on"`
	Active                bool      `json:"active"` // nimmt Anfragen an
	Filter                bool      `json:"filter"`
	FilterReady           bool      `json:"filterReady"`
	FilterError           string    `json:"filterError,omitempty"`
	Pause                 int64     `json:"pause"` // 0 keine, -1 bis auf Weiteres, sonst Ende
	Addrs                 []string  `json:"addrs"`
	Owned                 int       `json:"owned"`
	Foreign               []string  `json:"foreign"`
	Bypass                bool      `json:"bypass"`
	Nrpt                  int       `json:"nrpt"`
	V6                    bool      `json:"v6"`
	LanError              string    `json:"lanError,omitempty"`
	Damaged               string    `json:"damaged,omitempty"`
	Previous              bool      `json:"previous,omitempty"`
	Storage               string    `json:"storage,omitempty"`
	Old                   int64     `json:"old,omitempty"` // Bytes im Altbestand, der gelöscht werden darf
	Resolvers             []peerRow `json:"resolvers"`
	Degraded              bool      `json:"degraded"`
	Swing                 bool      `json:"swing"` // adaptive-plus wählt gerade vorübergehend automatisch
	Cache                 int       `json:"cache"`
	CacheSize             int       `json:"cacheSize"`
	Rules                 int       `json:"rules"`
	Updated               int64     `json:"updated"`
	ListsBusy             bool      `json:"listsBusy"`
	ListsBad              int       `json:"listsBad"`
	Etw                   bool      `json:"etw"`
	AppAttributionDropped uint64    `json:"appAttributionDropped,omitempty"`
	Auto                  bool      `json:"auto"`
	Local                 []string  `json:"local"`
	LanDoT                []string  `json:"lanDoT,omitempty"`
	LanDoH                []string  `json:"lanDoH,omitempty"`
	Up                    int64     `json:"up"` // Sekunden
	Dry                   bool      `json:"dry"`
	Api                   apiState  `json:"api"`
}

func (a *App) status() *Status {
	c := a.cfg()
	s := &Status{Version: Version, Config: c.Version, On: c.On, Filter: c.Filter, FilterReady: a.lists.ready.Load(), Addrs: a.srv.listening(), Bypass: a.bypass.Load(), LanError: a.lanBad, Damaged: a.damaged, Storage: a.storage, Old: a.old.Load(), Previous: a.previous, Rules: a.lists.cur.Load().Count, Auto: autostart(), Local: a.net.Load().servers, Up: int64(time.Since(a.began).Seconds()), Dry: a.dry, V6: a.v6 != "", Api: a.api.state(c)}
	s.LanDoT, s.LanDoH = a.srv.encryptedListening()
	if _, fingerprint, err := a.loadAPITLS(); err == nil {
		s.Api.Cert = fingerprint
	} else {
		if c.Api.On && c.Api.Lan && s.Api.Error == "" {
			s.Api.Error = err.Error()
		}
		if len(s.LanDoT)+len(s.LanDoH) > 0 && s.LanError == "" {
			s.LanError = err.Error()
		}
	}
	if _, fingerprint, err := a.loadAPIClientCA(); err == nil {
		s.Api.ClientCA = fingerprint
	} else if c.Api.On && c.Api.Lan && c.Api.ClientCert && s.Api.Error == "" {
		s.Api.Error = err.Error()
	}
	s.FilterError = a.lists.failure.Load().(string)
	s.Active = len(s.Addrs) > 0
	if c.paused(time.Now()) {
		s.Pause = c.PauseUntil
	}
	own, foreign := a.sw.state()
	s.Owned = len(own)
	s.Foreign = []string{}
	for _, x := range a.net.Load().list {
		if has(foreign, x.GUID) {
			s.Foreign = append(s.Foreign, x.Name)
		}
	}
	_, s.Nrpt = policy()
	s.Resolvers, s.Degraded = a.res.rows()
	if !c.On {
		for i := range s.Resolvers {
			r := &s.Resolvers[i]
			if r.State != "disabled" && r.State != "invalid" {
				r.State, r.Health, r.SelectionReason = "disabled", "disabled", "service-off"
			}
		}
	} else {
		network := false
		for _, x := range a.net.Load().list {
			network = network || x.Up && !x.Virtual
		}
		if !network {
			for i := range s.Resolvers {
				r := &s.Resolvers[i]
				if r.State != "disabled" && r.State != "unused" && r.State != "invalid" {
					r.State, r.Health, r.SelectionReason = "waiting", "waiting", "network"
				}
			}
		}
	}
	s.Swing = a.res.swinging()
	s.Cache, s.CacheSize = a.srv.cache.state()
	rows, last := a.lists.rows()
	s.Updated = last
	for _, r := range rows {
		s.ListsBusy = s.ListsBusy || r.Busy
		if r.On && r.Error != "" {
			s.ListsBad++
		}
	}
	a.apps.mu.Lock()
	s.Etw = a.apps.etw
	a.apps.mu.Unlock()
	s.AppAttributionDropped = a.apps.missed.Load()
	return s
}

func lowMemory() { debug.SetGCPercent(40); debug.SetMemoryLimit(1500 << 20) }
