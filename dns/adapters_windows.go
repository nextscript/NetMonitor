package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type Adapter struct {
	GUID    string   `json:"guid"`
	Name    string   `json:"name"`
	Desc    string   `json:"desc"`
	V4      []string `json:"v4"`
	Net     []string `json:"net"`
	V6      bool     `json:"v6"`
	Up      bool     `json:"up"`
	Virtual bool     `json:"virtual"` // VPN, Tunnel, virtuelle Maschinen: nie von selbst umstellen
	Gateway bool     `json:"gateway"`
	DNS     []string `json:"dns"`   // gerade wirksam
	Owned   bool     `json:"owned"` // zeigt auf diesen Dienst
	index   uint32
	suffix  string
	gate    []string // Adressen der Router
}

func adapters() ([]Adapter, error) {
	size := uint32(32 << 10)
	var b []byte
	for {
		b = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&b[0])), &size)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) || size > 4<<20 {
			return nil, err
		}
	}
	var r []Adapter
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&b[0])); a != nil; a = a.Next {
		if a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		x := Adapter{GUID: windows.BytePtrToString(a.AdapterName), Name: windows.UTF16PtrToString(a.FriendlyName), Desc: windows.UTF16PtrToString(a.Description), Up: a.OperStatus == windows.IfOperStatusUp, V6: a.Ipv6IfIndex != 0, index: a.IfIndex, suffix: strings.ToLower(windows.UTF16PtrToString(a.DnsSuffix)), V4: []string{}, Net: []string{}, DNS: []string{}}
		if x.index == 0 {
			x.index = a.Ipv6IfIndex
		}
		d := strings.ToLower(x.Desc + " " + x.Name)
		x.Virtual = a.IfType != windows.IF_TYPE_ETHERNET_CSMACD && a.IfType != windows.IF_TYPE_IEEE80211
		for _, w := range []string{"virtual", "vpn", "tap-", "wireguard", "wintun", "tunnel", "hyper-v", "vmware", "netbird", "tailscale", "zerotier", "openvpn", "loopback", "npcap"} {
			x.Virtual = x.Virtual || strings.Contains(d, w)
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			if ip, ok := netip.AddrFromSlice(u.Address.IP()); ok && ip.Unmap().Is4() {
				x.V4 = append(x.V4, ip.Unmap().String())
				x.Net = append(x.Net, netip.PrefixFrom(ip.Unmap(), int(u.OnLinkPrefixLength)).Masked().String())
			}
		}
		for u := a.FirstDnsServerAddress; u != nil; u = u.Next {
			if ip, ok := netip.AddrFromSlice(u.Address.IP()); ok {
				x.DNS = append(x.DNS, ip.Unmap().String())
			}
		}
		x.Gateway = a.FirstGatewayAddress != nil
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			if ip, ok := netip.AddrFromSlice(g.Address.IP()); ok && ip.Unmap().Is4() {
				x.gate = append(x.gate, ip.Unmap().String())
			}
		}
		r = append(r, x)
	}
	sort.SliceStable(r, func(i, j int) bool { return r[i].Up && !r[j].Up })
	return r, nil
}

const tcpKey, tcp6Key = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\`, `SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\`

func regKey(six bool) string {
	if six {
		return tcp6Key
	}
	return tcpKey
}

// staticDNS liest die fest eingetragenen Server; leer heißt automatisch.
func staticDNS(guid string, six bool) (string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, regKey(six)+guid, registry.QUERY_VALUE)
	if err != nil {
		return "", err
	}
	defer k.Close()
	s, _, err := k.GetStringValue("NameServer")
	if errors.Is(err, registry.ErrNotExist) {
		return "", nil
	}
	return strings.Trim(s, " ,"), err
}
func dhcpDNS(guid string) []string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, tcpKey+guid, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	s, _, _ := k.GetStringValue("DhcpNameServer")
	return split(s)
}
func split(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' || r == 0 })
}
func netsh(args ...string) error {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	c := exec.Command(filepath.Join(sys, "netsh.exe"), args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	t := time.AfterFunc(20*time.Second, func() {
		if c.Process != nil {
			_ = c.Process.Kill()
		}
	})
	defer t.Stop()
	if o, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("netsh: %s", strings.TrimSpace(string(o)))
	}
	return nil
}

// setDNS ist in Tests austauschbar.
var setDNS = func(guid string, index uint32, six bool, servers []string) error {
	fam := "ipv4"
	if six {
		fam = "ipv6"
	}
	name := fmt.Sprintf("name=%d", index)
	var err error
	if index == 0 {
		err = errors.New("adapter missing")
	} else if len(servers) == 0 {
		err = netsh("interface", fam, "set", "dnsservers", name, "source=dhcp", "validate=no")
	} else {
		for i, s := range servers {
			if i == 0 {
				err = netsh("interface", fam, "set", "dnsservers", name, "source=static", "address="+s, "validate=no")
			} else if err == nil {
				err = netsh("interface", fam, "add", "dnsservers", name, "address="+s, fmt.Sprintf("index=%d", i+1), "validate=no")
			}
		}
	}
	want := strings.Join(servers, ",")
	if got, e := staticDNS(guid, six); e == nil && strings.Join(split(got), ",") == want {
		return nil
	}
	// Adapter gerade nicht da oder netsh gescheitert: der Eintrag darf trotzdem nicht stehen bleiben
	k, e := registry.OpenKey(registry.LOCAL_MACHINE, regKey(six)+guid, registry.SET_VALUE)
	if e != nil {
		return errors.Join(err, e)
	}
	defer k.Close()
	return k.SetStringValue("NameServer", want)
}
var getDNS = staticDNS

// journal: Zustand vor der Umstellung, auf der Platte, bevor etwas geändert wird.
type owned struct {
	GUID string   `json:"guid"`
	Name string   `json:"name"`
	Old4 string   `json:"old4"` // leer = automatisch
	Old6 string   `json:"old6"`
	Set4 string   `json:"set4"`
	Set6 string   `json:"set6,omitempty"`
	Seen []string `json:"seen"` // damals wirksame Server
	At   int64    `json:"at"`
}
type Switcher struct {
	mu      sync.Mutex
	file    string
	own     []owned
	Foreign []string // von anderen Programmen geänderte Adapter, die NetMonitor nicht mehr anfasst
	list    func() ([]Adapter, error)
}

func newSwitcher(dir string) *Switcher {
	s := &Switcher{file: filepath.Join(dir, "adapters"+ext), list: adapters}
	_ = migrate(dir) // auch „restore“ und „uninstall“ kommen hier zuerst vorbei
	if ok, _ := get(s.file, kindAdapters, &s.own, nil); !ok {
		_ = json.Unmarshal(legacy(dir, "adapters.json"), &s.own)
	}
	return s
}
func (s *Switcher) save() error {
	return put(s.file, kindAdapters, s.own)
}
func (s *Switcher) find(guid string) *owned {
	for i := range s.own {
		if s.own[i].GUID == guid {
			return &s.own[i]
		}
	}
	return nil
}

// wanted: ausdrücklich gewählte Adapter, sonst alle echten mit Internetzugang.
func wanted(l []Adapter, pick []string) (r []Adapter) {
	for _, a := range l {
		in := false
		for _, g := range pick {
			in = in || g == a.GUID
		}
		if a.Up && (in || len(pick) == 0 && !a.Virtual && a.Gateway) {
			r = append(r, a)
		}
	}
	return
}

// apply stellt um; scheitert ein Adapter, kehren die in diesem Lauf geänderten zurück.
func (s *Switcher) apply(pick []string, v4, v6 string, again bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.list()
	if err != nil {
		return err
	}
	var now []string
	undo := func() {
		for _, g := range now {
			_ = s.back(g)
		}
	}
	if !again {
		s.Foreign = nil
	}
	for _, a := range wanted(l, pick) {
		set6 := ""
		if a.V6 {
			set6 = v6
		}
		o := s.find(a.GUID)
		cur4, err := getDNS(a.GUID, false)
		if err != nil {
			undo()
			return err
		}
		cur6, _ := getDNS(a.GUID, true)
		if o != nil && again && (cur4 != o.Set4 || o.Set6 != "" && cur6 != o.Set6) { // jemand anders hat umgestellt: dessen Wahl gilt
			if o.Set6 != "" && cur6 == o.Set6 {
				_ = setDNS(a.GUID, a.index, true, split(o.Old6))
			}
			if cur4 == o.Set4 {
				_ = setDNS(a.GUID, a.index, false, split(o.Old4))
			}
			s.Foreign = append(s.Foreign, a.GUID)
			s.forget(a.GUID)
			continue
		}
		if again && has(s.Foreign, a.GUID) {
			continue
		}
		if o != nil && o.Set4 == v4 && o.Set6 == set6 && cur4 == v4 && cur6 == set6 {
			continue
		}
		if o == nil {
			if cur4 == v4 { // Rest ohne Protokoll: nicht als „vorher“ merken
				cur4 = ""
				if len(dhcpDNS(a.GUID)) == 0 { // feste IP: automatisch hieße hier gar kein DNS
					cur4 = strings.Join(outside(a.gate), ",")
				}
			}
			if cur6 != "" && cur6 == v6 {
				cur6 = ""
			}
			s.own = append(s.own, owned{GUID: a.GUID, Name: a.Name, Old4: cur4, Old6: cur6, Seen: outside(a.DNS)})
			o = &s.own[len(s.own)-1]
		}
		o.Set4, o.Set6, o.At = v4, set6, time.Now().UnixMilli()
		if err = s.save(); err != nil {
			undo()
			return err
		}
		now = append(now, a.GUID)
		if err = setDNS(a.GUID, a.index, false, []string{v4}); err == nil && set6 != "" {
			err = setDNS(a.GUID, a.index, true, []string{set6})
		}
		if err != nil {
			undo()
			return err
		}
	}
	flushWindows()
	return nil
}
func has(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
func outside(l []string) (r []string) {
	r = []string{}
	for _, s := range l {
		if a, err := netip.ParseAddr(s); err == nil && !a.IsLoopback() && !a.IsUnspecified() && !strings.HasPrefix(s, "fec0:") {
			r = append(r, s)
		}
	}
	return
}
func (s *Switcher) forget(guid string) {
	for i := range s.own {
		if s.own[i].GUID == guid {
			s.own = append(s.own[:i], s.own[i+1:]...)
			break
		}
	}
	_ = s.save()
}

// back setzt einen Adapter zurück, aber nur, soweit dort noch der eigene Eintrag steht.
func (s *Switcher) back(guid string) error {
	o := s.find(guid)
	if o == nil {
		return nil
	}
	var index uint32
	if l, err := s.list(); err == nil {
		for _, a := range l {
			if a.GUID == guid {
				index = a.index
			}
		}
	}
	var bad error
	for _, six := range []bool{false, true} {
		set, old := o.Set4, o.Old4
		if six {
			set, old = o.Set6, o.Old6
		}
		cur, err := getDNS(guid, six)
		if set == "" || err != nil || cur != set { // Adapter gelöscht oder fremde Änderung
			continue
		}
		bad = errors.Join(bad, setDNS(guid, index, six, split(old)))
	}
	if bad == nil {
		s.forget(guid)
	}
	return bad
}
func (s *Switcher) restore() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var bad error
	for _, o := range append([]owned{}, s.own...) {
		bad = errors.Join(bad, s.back(o.GUID))
	}
	s.Foreign = nil
	flushWindows()
	return bad
}
func (s *Switcher) state() (own, foreign []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.own {
		own = append(own, o.GUID)
	}
	return own, append([]string{}, s.Foreign...)
}

// gateways: die Router der echten Adapter. In fast jedem Heimnetz beantworten sie auch DNS.
func gateways(l []Adapter) (r []string) {
	for _, a := range l {
		if !a.Up || a.Virtual {
			continue
		}
		for _, g := range outside(a.gate) {
			if !has(r, g) {
				r = append(r, g)
			}
		}
	}
	return
}

// local: DNS-Server, die das Netz nennt oder die vor der Umstellung galten; und die Suffixe der Adapter.
func (s *Switcher) local(l []Adapter) (servers, zones []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	add := func(v []string) {
		for _, x := range outside(v) {
			if !has(servers, x) {
				servers = append(servers, x)
			}
		}
	}
	for pass := range 2 { // echte Adapter zuerst
		for _, a := range l {
			if !a.Up || a.Virtual != (pass == 1) || a.Virtual && !a.Gateway && len(a.DNS) == 0 {
				continue
			}
			if o := s.find(a.GUID); o != nil {
				add(split(o.Old4))
				if o.Old4 == "" {
					add(dhcpDNS(a.GUID))
				}
				add(split(o.Old6))
				if len(servers) == 0 {
					add(o.Seen)
				}
			} else {
				add(a.DNS)
			}
			if z := normal(a.suffix); z != "" && !has(zones, z) {
				zones = append(zones, z)
			}
		}
	}
	if len(servers) == 0 { // feste IP ohne brauchbaren DNS-Eintrag
		servers = gateways(l)
	}
	return
}

var dnsapi = windows.NewLazySystemDLL("dnsapi.dll")

func flushWindows() { dnsapi.NewProc("DnsFlushResolverCache").Call() }

// policy: Vorgaben des Unternehmens oder eines VPN, die stärker sind als die Adaptereinstellung.
func policy() (forced bool, nrpt int) {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`, registry.QUERY_VALUE); err == nil {
		s, _, _ := k.GetStringValue("NameServer")
		forced = s != ""
		k.Close()
	}
	for _, p := range []string{`SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`, `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, p, registry.ENUMERATE_SUB_KEYS); err == nil {
			n, _ := k.ReadSubKeyNames(-1)
			nrpt += len(n)
			k.Close()
		}
	}
	return
}
func powerSaving() bool {
	var s [12]byte
	r, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemPowerStatus").Call(uintptr(unsafe.Pointer(&s[0])))
	return r != 0 && s[3] == 1
}
func systemDir() string { d, _ := windows.GetSystemDirectory(); return d }
