package main

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/miekg/dns"
	"golang.org/x/sys/windows"
)

// App verbindet alle Teile. Die Oberfläche spricht nur über die Befehle in ipc.go damit.
type App struct {
	dir      string
	port     string // nur zum Entwickeln: anderer Port, Adapter bleiben unberührt
	dry      bool
	mu       sync.Mutex // eine Änderung zur Zeit
	srv      *Server
	res      *Resolvers
	lists    *Lists
	store    *Store
	hits     *Hits
	apps     *Apps
	sw       *Switcher
	ctx      context.Context
	stop     context.CancelFunc
	net      atomic.Pointer[netState]
	print    string
	v4, v6   string
	stopETW  func()
	bypass   atomic.Bool
	damaged  string
	old      atomic.Int64 // Größe des Altbestands, wenn er weg darf
	previous bool         // damaged, aber der vorige Stand gilt
	storage  string       // Umstellung der Speicherstände unterbrochen
	lanBad   string
	catalog  atomic.Pointer[catalogState]
	began    time.Time
	api      apiServer
}
type netState struct {
	list    []Adapter
	servers []string
	zones   []string
}
type catalogState struct {
	List  []Provider `json:"list"`
	At    int64      `json:"at"`
	Error string     `json:"error,omitempty"`
}

func newApp(dir, port string) *App {
	a := &App{dir: dir, port: port, dry: port != "", hits: &Hits{}, began: time.Now()}
	a.api.salt = rand.Text()
	_ = os.MkdirAll(dir, 0o700)
	a.ctx, a.stop = context.WithCancel(context.Background())
	done := migrated(dir)
	moveErr := migrate(dir)
	c, err := loadConfig(dir)
	if err != nil {
		a.damaged = err.Error()
		a.previous = errors.Is(err, errPrevious)
	}
	if moveErr != nil {
		a.storage = moveErr.Error()
	} else if done && err == nil {
		restarted(dir)
	}
	a.old.Store(oldBytes(dir))
	a.net.Store(&netState{})
	a.sw = newSwitcher(dir)
	a.res = newResolvers(func() []string { return a.net.Load().servers })
	a.res.router.x.(*routerUp).gates = func() []string { return gateways(a.net.Load().list) }
	a.store = newStore(dir, a.hits, c.Log, c.LogHours)
	a.srv = newServer(c, a.res, a.store, a.hits)
	a.srv.zones = func() []string { return a.net.Load().zones }
	a.srv.saving = powerSaving
	a.apps = newApps()
	a.srv.apps = a.apps
	a.lists = newLists(dir, a.res.dial, func() *Config { return a.srv.cfg.Load() }, a.hits, func() {
		if !a.dry {
			flushWindows()
		}
	})
	a.srv.lists = a.lists
	a.look()
	a.res.apply(c, true)
	a.catalog.Store(a.loadCatalog())
	// Vor dem Öffnen des DNS-Ports muss der gültige Filterstand bereitstehen.
	a.lists.rebuild()
	return a
}
func (a *App) cfg() *Config { return a.srv.cfg.Load() }
func (a *App) run() {
	go a.lists.run(a.ctx)
	go a.srv.prefetcher(a.ctx)
	a.watchApps(a.cfg())
	a.mu.Lock()
	_ = a.openAPI()
	a.mu.Unlock()
	if a.cfg().On {
		a.mu.Lock()
		if err := a.open(); err == nil && !a.dry {
			_ = a.sw.apply(a.cfg().Adapters, a.v4, a.v6, true)
		} else if err != nil {
			_ = a.sw.restore() // ohne Dienst darf Windows nicht hierher zeigen
		}
		a.mu.Unlock()
		go a.verify()
		if a.online() {
			go a.res.check(a.ctx, "")
		}
	} else if own, _ := a.sw.state(); len(own) > 0 {
		_ = a.sw.restore()
	}
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		last := time.Now()
		for n := 0; ; n++ {
			select {
			case <-a.ctx.Done():
				return
			case <-t.C:
			}
			now := time.Now()
			slept := now.Round(0).Sub(last.Round(0)) > time.Minute
			last = now
			a.store.flush(now, false)
			if n%60 == 59 {
				a.store.save()
			}
			if n%360 == 359 {
				a.store.settings(a.cfg().Log, a.cfg().LogHours)
			}
			if n%2 == 1 || slept {
				a.follow(slept)
			}
			a.expire(now)
			a.res.tick(a.ctx, now, a.online)
			if n%60 == 1 && a.cfg().On {
				go a.verify()
			}
		}
	}()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-a.ctx.Done():
				return
			case now := <-t.C:
				if a.online() {
					a.res.maintain(a.ctx, now)
				}
			}
		}
	}()
}

// online: Darf der Dienst jetzt von sich aus Resolver nachmessen?
func (a *App) online() bool {
	if !a.cfg().On || a.srv.saving() {
		return false
	}
	for _, x := range a.net.Load().list {
		if x.Up && !x.Virtual {
			return true
		}
	}
	return false
}

// follow reagiert auf Adapterwechsel, neue DHCP-Server, VPN und die Rückkehr aus dem Standby.
func (a *App) follow(slept bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	was := a.print
	a.look()
	changed := a.print != was || slept
	c := a.cfg()
	if changed {
		a.res.apply(c, true)
		a.srv.cache.flush("")
		if c.On && a.online() {
			go a.res.check(a.ctx, "")
		}
	}
	a.followAPI(changed)
	if !c.On {
		return
	}
	if len(a.srv.listening()) == 0 {
		if a.open() != nil {
			_ = a.sw.restore()
			return
		}
	} else if changed && c.Lan {
		a.srv.stop()
		if a.open() != nil {
			_ = a.sw.restore()
			return
		}
	}
	if !a.dry {
		_ = a.sw.apply(c.Adapters, a.v4, a.v6, true)
		a.look()
	}
	if changed {
		go a.verify()
	}
}
func (a *App) look() {
	l, err := a.sw.list()
	if err != nil {
		return
	}
	own, _ := a.sw.state()
	for i := range l {
		l[i].Owned = has(own, l[i].GUID)
	}
	n := &netState{list: l}
	n.servers, n.zones = a.sw.local(l)
	var p []string
	for _, x := range l {
		if x.Up {
			p = append(p, x.GUID+strings.Join(x.V4, "+"))
		}
	}
	sort.Strings(p)
	a.print = strings.Join(append(p, n.servers...), "|")
	a.net.Store(n)
}

// open startet die Empfänger und fragt sich selbst, ob wirklich dieser Dienst antwortet.
func (a *App) open() error {
	port := "53"
	try4, try6 := []string{"127.0.0.1", "127.0.0.53", "127.0.0.54"}, "::1"
	if a.port != "" {
		port, try4 = a.port, try4[:1]
	}
	var err error
	a.v4, a.v6 = "", ""
	for _, ip := range try4 {
		if err = a.srv.start(net.JoinHostPort(ip, port), nil); err != nil {
			continue
		}
		if err = a.self(net.JoinHostPort(ip, port)); err == nil {
			a.v4 = ip
			break
		}
		a.srv.stop()
	}
	if a.v4 == "" {
		who := ""
		if p := portOwner(netip.MustParseAddrPort("127.0.0.1:"+port), true); p != 0 {
			who = processPath(p)
		}
		return fail("port", who+" "+err.Error())
	}
	if a.srv.start(net.JoinHostPort(try6, port), nil) == nil && a.self(net.JoinHostPort(try6, port)) == nil {
		a.v6 = try6
	}
	a.lanBad = ""
	if c := a.cfg(); c.Lan && !a.dry {
		n := 0
		for _, x := range a.net.Load().list {
			if !x.Up || !has(c.LanAdapters, x.GUID) {
				continue
			}
			for i, ip := range x.V4 {
				if i >= len(x.Net) {
					continue
				}
				p, e := netip.ParsePrefix(x.Net[i])
				address, parseErr := netip.ParseAddr(ip)
				if e != nil || parseErr != nil || !privateLANPrefix(p, address) { // nie an einer öffentlichen Adresse
					continue
				}
				if e = a.srv.start(net.JoinHostPort(ip, port), []netip.Prefix{p}); e != nil {
					a.lanBad = e.Error()
				} else {
					n++
				}
			}
		}
		if n > 0 {
			if e := lanFirewall(true); e != nil {
				a.lanBad = e.Error()
			}
			a.refreshLANEncryption()
		} else {
			if a.lanBad == "" {
				a.lanBad = "no private address"
			}
			a.refreshLANEncryption()
		}
	} else if !a.dry {
		_ = lanFirewall(false)
	}
	return nil
}

// refreshLANEncryption replaces only DoT/DoH listeners. Importing or rotating
// a certificate never interrupts the port-53 listener used by Windows.
func (a *App) refreshLANEncryption() {
	a.srv.stopEncrypted()
	if a.dry {
		return
	}
	c := a.cfg()
	if !c.Lan {
		_ = lanSecureFirewall(false, false)
		return
	}
	cert, _, err := a.loadAPITLS()
	if err != nil {
		_ = lanSecureFirewall(false, false)
		return
	}
	plain := map[string]bool{}
	for _, addr := range a.srv.listening() {
		plain[addr] = true
	}
	dot, doh := false, false
	for _, adapter := range a.net.Load().list {
		if !adapter.Up || !has(c.LanAdapters, adapter.GUID) {
			continue
		}
		for i, ip := range adapter.V4 {
			if i >= len(adapter.Net) {
				continue
			}
			address, err := netip.ParseAddr(ip)
			if err != nil || !address.Is4() || !address.IsPrivate() || !plain[net.JoinHostPort(ip, "53")] {
				continue
			}
			prefix, err := netip.ParsePrefix(adapter.Net[i])
			if err != nil || !privateLANPrefix(prefix, address) {
				continue
			}
			if cert.Leaf.VerifyHostname(ip) != nil {
				a.lanBad = "TLS certificate does not cover LAN address"
				continue
			}
			if e := a.srv.startDoT(net.JoinHostPort(ip, "853"), prefix, cert); e == nil {
				dot = true
			} else {
				a.lanBad = e.Error()
			}
			if e := a.srv.startDoH(net.JoinHostPort(ip, "8053"), prefix, cert); e == nil {
				doh = true
			} else {
				a.lanBad = e.Error()
			}
		}
	}
	if e := lanSecureFirewall(dot, doh); e != nil {
		a.lanBad = e.Error()
	}
}
func lanFirewall(on bool) error {
	if !on {
		return errors.Join(allowIn("NetMonitor DNS", "lan-rule", nil, 0), lanSecureFirewall(false, false))
	}
	return allowIn("NetMonitor DNS", "lan-rule", []string{"UDP", "TCP"}, 53)
}
func lanSecureFirewall(dot, doh bool) error {
	var result error
	if dot {
		result = errors.Join(result, allowIn("NetMonitor DNS over TLS", "dot-rule", []string{"TCP"}, 853))
	} else {
		result = errors.Join(result, allowIn("NetMonitor DNS over TLS", "dot-rule", nil, 0))
	}
	if doh {
		result = errors.Join(result, allowIn("NetMonitor DNS over HTTPS", "doh-rule", []string{"TCP"}, 8053))
	} else {
		result = errors.Join(result, allowIn("NetMonitor DNS over HTTPS", "doh-rule", nil, 0))
	}
	return result
}

// allowIn öffnet einen Anschluss in der Windows-Firewall für das eigene Netz; ohne Protokolle nimmt es die Freigabe zurück.
func allowIn(rule, mark string, protos []string, port int) error {
	name := "name=" + rule
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	flag := filepath.Join(dataDir(), mark)
	if _, e := os.Stat(flag); e == nil || len(protos) > 0 {
		_ = netsh("advfirewall", "firewall", "delete", "rule", name)
		os.Remove(flag)
	}
	if len(protos) == 0 {
		return nil
	}
	_ = os.WriteFile(flag, nil, 0o600)
	for _, p := range protos {
		if err = netsh("advfirewall", "firewall", "add", "rule", name, "dir=in", "action=allow", "program="+exe, "protocol="+p, "localport="+strconv.Itoa(port), "remoteip=localsubnet", "profile=private"); err != nil {
			return err
		}
	}
	return nil
}

// self: UDP und TCP, an der Prüfzone erkennbar, dass kein anderes Programm auf dem Port sitzt.
func (a *App) self(addr string) error {
	for _, n := range []string{"udp", "tcp"} {
		name := randomID() + "." + checkZone
		c := &dns.Client{Net: n, Timeout: 2 * time.Second}
		m, _, err := c.Exchange(question(name+".", dns.TypeA), addr)
		if err != nil {
			return err
		}
		if _, ok := a.srv.seen.LoadAndDelete(name); !ok || len(m.Answer) != 1 {
			return errors.New("another program answers on " + addr)
		}
	}
	return nil
}

// verify fragt über Windows selbst. Kommt die Frage hier nicht an, geht DNS an diesem Dienst vorbei.
func (a *App) verify() {
	if a.dry {
		return
	}
	name := randomID() + "." + checkZone
	p, _ := windows.UTF16PtrFromString(name)
	for range 2 {
		var r uintptr
		dnsapi.NewProc("DnsQuery_W").Call(uintptr(unsafe.Pointer(p)), 1, 0x8|0x40, 0, uintptr(unsafe.Pointer(&r)), 0)
		if r != 0 {
			dnsapi.NewProc("DnsFree").Call(r, 1)
		}
		if _, ok := a.srv.seen.LoadAndDelete(name); ok {
			a.bypass.Store(false)
			return
		}
		time.Sleep(time.Second)
	}
	a.bypass.Store(a.cfg().On)
}

// expire beendet Pausen und befristete Ausnahmen, auch solche aus der Zeit vor einem Neustart.
func (a *App) expire(now time.Time) {
	c := a.cfg()
	due := c.PauseUntil > 0 && c.PauseUntil <= now.UnixMilli()
	for _, r := range c.Rules {
		due = due || r.Until > 0 && r.Until <= now.UnixMilli()
	}
	if !due {
		return
	}
	_ = a.change(func(n *Config) error {
		if n.PauseUntil > 0 && n.PauseUntil <= now.UnixMilli() {
			n.PauseUntil = 0
		}
		keep := []Rule{}
		for _, r := range n.Rules {
			if r.Until == 0 || r.Until > now.UnixMilli() {
				keep = append(keep, r)
			}
		}
		n.Rules = keep
		return nil
	})
}

// change prüft und speichert erst, dann gilt es. Fehler lassen alles beim Alten.
func (a *App) change(f func(n *Config) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.changeLocked(f)
}
func (a *App) changeLocked(f func(n *Config) error) error {
	o := a.cfg()
	n := o.clone()
	if err := f(n); err != nil {
		return err
	}
	n.fill()
	n.absorb()
	if err := n.check(); err != nil {
		return err
	}
	n.Version = o.Version + 1
	if err := put(filepath.Join(a.dir, "adblock"+ext), kindAdblock, n); err != nil {
		return fail("write", err)
	}
	a.srv.cfg.Store(n)
	same := func(x, y any) bool { return reflect.DeepEqual(x, y) }
	if !same(o.Upstreams, n.Upstreams) || o.Custom != n.Custom || o.Mix != n.Mix || o.Strategy != n.Strategy || o.Failover != n.Failover || o.Fallback != n.Fallback || o.EncryptedOnly != n.EncryptedOnly || !same(o.Zones, n.Zones) || o.Timeout != n.Timeout || !same(o.Bootstrap, n.Bootstrap) {
		a.res.apply(n, o.Timeout != n.Timeout || o.EncryptedOnly != n.EncryptedOnly || !same(o.Bootstrap, n.Bootstrap))
		a.srv.cache.flush("")
		if n.On && a.online() {
			go a.res.check(a.ctx, "")
		}
	}
	if o.TTLMin != n.TTLMin || o.TTLMax != n.TTLMax {
		a.srv.cache.flush("")
	}
	if o.CacheMB != n.CacheMB {
		a.srv.cache.resize(n.CacheMB << 20)
	}
	if o.Log != n.Log || o.LogHours != n.LogHours {
		a.store.settings(n.Log, n.LogHours)
	}
	if o.Apps != n.Apps {
		a.watchApps(n)
	}
	if !same(o.Lists, n.Lists) {
		a.lists.moved(o.Lists, n.Lists)
		go func() { a.lists.rebuild(); a.lists.poke() }()
	} else if !same(o.Rules, n.Rules) || o.Own != n.Own || o.Walls != n.Walls || (o.BlockMode == "default") != (n.BlockMode == "default") {
		a.lists.rules()
	} else if (o.Filter != n.Filter || o.PauseUntil != n.PauseUntil || o.BlockMode != n.BlockMode || o.BlockV4 != n.BlockV4 || o.BlockV6 != n.BlockV6 || o.BlockTTL != n.BlockTTL || o.TTLMin != n.TTLMin || o.TTLMax != n.TTLMax || o.SafeSearch != n.SafeSearch || !same(o.Rewrites, n.Rewrites)) && !a.dry {
		flushWindows()
	}
	if o.On && n.On && (o.Lan != n.Lan || !same(o.LanAdapters, n.LanAdapters)) {
		a.srv.stop()
		if err := a.open(); err != nil {
			_ = a.sw.restore()
			return err
		}
	}
	if o.On && n.On && !same(o.Adapters, n.Adapters) && !a.dry {
		if err := a.sw.restore(); err != nil {
			return fail("adapter", err)
		}
		if err := a.sw.apply(n.Adapters, a.v4, a.v6, false); err != nil {
			return fail("adapter", err)
		}
		a.look()
	}
	if n.Api.On && n.Api.Lan && !same(o.LanAdapters, n.LanAdapters) {
		_ = a.openAPI() // ungültige Auswahl lässt nur Loopback offen und erscheint im API-Status
	}
	return nil
}
func (a *App) watchApps(c *Config) {
	if a.stopETW != nil {
		a.stopETW()
		a.stopETW = nil
	}
	if c.Apps {
		if s, err := a.apps.watch(); err == nil {
			a.stopETW = s
		}
	}
}

// prepareFilter completes a locally requested activation before Windows can
// point at this listener. On upgrade, recover establishes a fresh DPAPI seal.
func (a *App) prepareFilter(c *Config) error {
	if !c.Filter {
		return nil
	}
	a.lists.rebuild()
	if a.lists.ready.Load() {
		return nil
	}
	filterCtx, cancel := context.WithTimeout(a.ctx, 5*time.Minute)
	defer cancel()
	if !a.lists.trusted.Load() {
		if err := a.lists.recover(filterCtx); err != nil {
			return fail("filter", err)
		}
	} else {
		a.lists.update(filterCtx, nil, true)
		a.lists.rebuild()
	}
	if !a.lists.ready.Load() {
		return fail("filter", a.lists.failure.Load())
	}
	return nil
}

func selfTestResponse(m *dns.Msg, err error) error {
	if err != nil {
		return fail("selftest", err)
	}
	if m == nil {
		return fail("selftest", "empty response")
	}
	if m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
		return fail("selftest", dns.RcodeToString[m.Rcode])
	}
	return nil
}

// activate: erst prüfen, dann Windows umstellen. Jeder Fehler führt zum vorherigen Zustand zurück.
func (a *App) activate() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if forced, _ := policy(); forced && !a.dry {
		return fail("policy", "NameServer")
	}
	a.look()
	c := a.cfg()
	if c.Custom {
		n := 0
		for _, u := range c.Upstreams {
			if u.On {
				n++
			}
		}
		if n == 0 {
			return fail("no-resolver", "")
		}
	}
	if err := a.prepareFilter(c); err != nil {
		return err
	}
	ctx, stop := context.WithTimeout(a.ctx, 15*time.Second)
	defer stop()
	a.res.apply(c, false)
	if a.res.probe(ctx) == 0 {
		l, _ := a.res.rows()
		d := ""
		for _, r := range l {
			if r.Detail != "" {
				d = r.Name + ": " + r.Detail
			}
		}
		return fail("unreachable", d)
	}
	if len(a.srv.listening()) == 0 {
		if err := a.open(); err != nil {
			return err
		}
	}
	back := func(err error) error {
		a.srv.stop()
		if e := a.sw.restore(); e != nil {
			err = errors.Join(err, e)
		}
		return err
	}
	cl := &dns.Client{Timeout: 7 * time.Second}
	port := a.port
	if port == "" {
		port = "53"
	}
	q := question("example.com.", dns.TypeA)
	q.IsEdns0().SetDo()
	if m, _, err := cl.ExchangeContext(ctx, q, net.JoinHostPort(a.v4, port)); err != nil || m == nil || m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
		return back(selfTestResponse(m, err))
	}
	if !a.dry {
		if len(wanted(a.net.Load().list, c.Adapters)) == 0 {
			return back(fail("no-adapter", ""))
		}
		if err := a.sw.apply(c.Adapters, a.v4, a.v6, false); err != nil {
			return back(fail("adapter", err))
		}
	}
	if err := a.changeLocked(func(n *Config) error { n.On = true; return nil }); err != nil {
		return back(err)
	}
	a.look()
	a.lists.poke()
	a.verify()
	return nil
}
func (a *App) deactivate() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.sw.restore(); err != nil {
		return fail("restore", err)
	}
	if err := a.changeLocked(func(n *Config) error { n.On = false; return nil }); err != nil {
		return err
	}
	a.res.ad.halt()
	a.res.pauseChecks()
	a.srv.stop()
	if !a.dry {
		_ = lanFirewall(false)
	}
	a.bypass.Store(false)
	a.look()
	return nil
}

// close beendet alles; zuerst bekommt Windows seine alten DNS-Server zurück.
func (a *App) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.api.close()
	_ = a.sw.restore()
	a.stop()
	if a.stopETW != nil {
		a.stopETW()
	}
	a.srv.stop()
	a.store.flush(time.Now(), true)
	a.store.save()
}

func (a *App) loadCatalog() *catalogState {
	p := filepath.Join(a.dir, "resolvers.md")
	b, e1 := os.ReadFile(p)
	s, e2 := os.ReadFile(p + ".minisig")
	if e1 != nil || e2 != nil || verifyMinisign(catalogKey, b, s) != nil {
		return &catalogState{List: []Provider{}}
	}
	t := int64(0)
	if i, err := os.Stat(p); err == nil {
		t = i.ModTime().UnixMilli()
	}
	return &catalogState{List: parseCatalog(b), At: t}
}

// updateCatalog lädt die Liste von DNSCrypt; nur mit gültiger Unterschrift ersetzt sie die alte.
func (a *App) updateCatalog(ctx context.Context) error {
	get := func(u string) ([]byte, error) {
		q, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			return nil, err
		}
		q.Header.Set("User-Agent", "NetMonitor")
		r, err := a.lists.client.Do(q)
		if err != nil {
			return nil, err
		}
		defer r.Body.Close()
		if r.StatusCode != 200 {
			return nil, errors.New(r.Status)
		}
		return io.ReadAll(io.LimitReader(r.Body, 8<<20))
	}
	b, err := get(catalogURL)
	var s []byte
	if err == nil {
		s, err = get(catalogURL + ".minisig")
	}
	if err != nil {
		return fail("download", err)
	}
	if err = verifyMinisign(catalogKey, b, s); err != nil {
		return fail("signature", err)
	}
	if len(parseCatalog(b)) == 0 {
		return fail("signature", "empty")
	}
	p := filepath.Join(a.dir, "resolvers.md")
	if err = errors.Join(writeFile(p, b), writeFile(p+".minisig", s)); err != nil {
		return fail("write", err)
	}
	a.catalog.Store(a.loadCatalog())
	return nil
}
