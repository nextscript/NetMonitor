package main

import (
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// Wer hat gefragt? Entweder gehört der Absenderport dem Programm selbst, oder der DNS-Client von Windows fragt
// stellvertretend; dann nennt sein Ereignisprotokoll (ETW) das Programm. Ist beides nicht eindeutig, bleibt es offen.
var (
	iphlp        = windows.NewLazySystemDLL("iphlpapi.dll")
	getUDP       = iphlp.NewProc("GetExtendedUdpTable")
	getTCP       = iphlp.NewProc("GetExtendedTcpTable")
	advapi       = windows.NewLazySystemDLL("advapi32.dll")
	startTrace   = advapi.NewProc("StartTraceW")
	controlTrace = advapi.NewProc("ControlTraceW")
	enableTrace  = advapi.NewProc("EnableTraceEx2")
	openTrace    = advapi.NewProc("OpenTraceW")
	processTrace = advapi.NewProc("ProcessTrace")
	closeTrace   = advapi.NewProc("CloseTrace")
	portBuffers  = sync.Pool{New: func() any { return make([]byte, 32<<10) }}
)

func portBuffer(size uint32) []byte {
	b := portBuffers.Get().([]byte)
	if cap(b) < int(size) {
		portBuffers.Put(b)
		return make([]byte, size)
	}
	return b[:size]
}
func releasePortBuffer(b []byte) {
	if cap(b) <= 128<<10 {
		portBuffers.Put(b)
	}
}

type client struct{ pid uint32 }
type lookupEvent struct {
	name string
	typ  uint32
	pid  uint32
	path string
	at   time.Time
}
type Apps struct {
	mu     sync.Mutex
	lookup chan struct{} // begrenzte parallele Porttabellen-Abfragen
	missed atomic.Uint64
	events []lookupEvent
	paths  map[uint32]pathAt
	cache  uint32 // PID des DNS-Clients von Windows
	cacheT time.Time
	etw    bool
}
type pathAt struct {
	p  string
	at time.Time
}

func newApps() *Apps { return &Apps{paths: map[uint32]pathAt{}, lookup: make(chan struct{}, 4)} }

// capture starts attribution while the client socket is still open. The DNS
// answer never waits for the Windows port table; overload stays unknown.
func (a *Apps) capture(s *Store, e *Entry, from netip.AddrPort, udp bool) func(bool) {
	select {
	case a.lookup <- struct{}{}:
	default:
		a.missed.Add(1)
		return nil
	}
	done := make(chan bool, 1)
	go func() {
		defer func() { <-a.lookup }()
		who := a.sender(from, udp)
		if <-done {
			a.assign(s, e, who)
		}
	}()
	return func(count bool) { done <- count }
}

// tableOwner sucht die PID zu einem lokalen Port. addrOff/portOff/pidOff beschreiben den Aufbau einer Zeile.
func tableOwner(proc *windows.LazyProc, class uintptr, v6 bool, row, addr, port, pid int, want netip.AddrPort) (uint32, bool) {
	af := uintptr(windows.AF_INET)
	if v6 {
		af = windows.AF_INET6
	}
	size := uint32(32 << 10)
	for range 4 {
		if size > 1<<20 {
			return 0, false
		}
		b := portBuffer(size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0, af, class, 0)
		if r == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			releasePortBuffer(b)
			size += 8 << 10
			continue
		}
		if r != 0 {
			releasePortBuffer(b)
			return 0, false
		}
		n := int(*(*uint32)(unsafe.Pointer(&b[0])))
		var any uint32
		for i := 0; i < n && 4+(i+1)*row <= len(b); i++ {
			x := b[4+i*row:]
			if uint16(x[port])<<8|uint16(x[port+1]) != want.Port() {
				continue
			}
			var a netip.Addr
			if v6 {
				a = netip.AddrFrom16([16]byte(x[addr : addr+16]))
			} else {
				a = netip.AddrFrom4([4]byte(x[addr : addr+4]))
			}
			p := *(*uint32)(unsafe.Pointer(&x[pid]))
			if a.Unmap() == want.Addr().Unmap() {
				releasePortBuffer(b)
				return p, true
			}
			if a.IsUnspecified() {
				any = p
			}
		}
		releasePortBuffer(b)
		return any, any != 0
	}
	return 0, false
}
func portOwner(a netip.AddrPort, udp bool) uint32 {
	v6 := a.Addr().Is6() && !a.Addr().Is4In6()
	var p uint32
	switch {
	case udp && !v6:
		p, _ = tableOwner(getUDP, 1, false, 12, 0, 4, 8, a)
	case udp:
		p, _ = tableOwner(getUDP, 1, true, 28, 0, 20, 24, a)
	case !v6:
		p, _ = tableOwner(getTCP, 5, false, 24, 4, 8, 20, a)
	default:
		p, _ = tableOwner(getTCP, 5, true, 56, 0, 20, 52, a)
	}
	if p == 0 && udp { // ein IPv6-Socket kann auch über IPv4 senden
		p, _ = tableOwner(getUDP, 1, true, 28, 0, 20, 24, netip.AddrPortFrom(netip.IPv6Unspecified(), a.Port()))
	}
	return p
}
func (a *Apps) sender(from netip.AddrPort, udp bool) *client { return &client{portOwner(from, udp)} }
func processPath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	b := make([]uint16, 1024)
	n := uint32(len(b))
	if windows.QueryFullProcessImageName(h, 0, &b[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(b[:n])
}
func (a *Apps) path(pid uint32) string {
	a.mu.Lock()
	p, ok := a.paths[pid]
	a.mu.Unlock()
	if ok && time.Since(p.at) < 10*time.Second { // PIDs werden wiederverwendet
		return p.p
	}
	s := processPath(pid)
	a.mu.Lock()
	if len(a.paths) > 500 {
		clear(a.paths)
	}
	a.paths[pid] = pathAt{s, time.Now()}
	a.mu.Unlock()
	return s
}
func (a *Apps) dnsClient() uint32 {
	a.mu.Lock()
	defer a.mu.Unlock()
	if time.Since(a.cacheT) < time.Minute {
		return a.cache
	}
	a.cacheT, a.cache = time.Now(), 0
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0
	}
	m := mgr.Mgr{Handle: h}
	defer m.Disconnect()
	n, _ := windows.UTF16PtrFromString("Dnscache")
	x, err := windows.OpenService(m.Handle, n, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0
	}
	s := &mgr.Service{Name: "Dnscache", Handle: x}
	defer s.Close()
	if q, err := s.Query(); err == nil {
		a.cache = q.ProcessId
	}
	return a.cache
}

// assign trägt das Programm ein, sofort oder sobald das Ereignis von Windows da ist.
func (a *Apps) assign(s *Store, e *Entry, c *client) {
	if c.pid == 0 {
		return
	}
	if c.pid != a.dnsClient() {
		if p := a.path(c.pid); p != "" {
			s.name(e, filepath.Base(p), p, c.pid)
		}
		return
	}
	a.mu.Lock()
	on := a.etw
	a.mu.Unlock()
	if !on {
		return
	}
	name, typ, at := e.Name, e.Type, time.UnixMilli(e.T)
	time.AfterFunc(2500*time.Millisecond, func() {
		if x := a.match(name, typ, at); x != nil {
			s.name(e, filepath.Base(x.path), x.path, x.pid)
		}
	})
}

// match: nur wenn genau ein Programm diesen Namen kurz zuvor wollte.
func (a *Apps) match(name, typ string, at time.Time) *lookupEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	var r *lookupEvent
	for i := range a.events {
		x := &a.events[i]
		if x.name != name || x.at.Before(at.Add(-3*time.Second)) || x.at.After(at.Add(500*time.Millisecond)) || x.path == "" {
			continue
		}
		if r != nil && r.path != x.path {
			return nil
		}
		r = x
	}
	if r == nil {
		return nil
	}
	c := *r
	return &c
}
func (a *Apps) add(x lookupEvent) {
	x.path = a.path(x.pid)
	a.mu.Lock()
	defer a.mu.Unlock()
	i := 0
	for i < len(a.events) && a.events[i].at.Before(x.at.Add(-10*time.Second)) {
		i++
	}
	if i > 0 || len(a.events) > 5000 {
		a.events = append([]lookupEvent{}, a.events[max(i, len(a.events)-4000):]...)
	}
	a.events = append(a.events, x)
}

// ---- ETW: Anbieter Microsoft-Windows-DNS-Client, Ereignis 3006 „DNS-Abfrage wird aufgerufen“
const sessionName = "NetMonitorDNS"

type traceProps struct {
	size, prov             uint32
	hist                   uint64
	stamp                  int64
	guid                   windows.GUID
	client, flags          uint32
	bufSize, minBuf        uint32
	maxBuf, maxFile        uint32
	mode, flush            uint32
	enable, age            uint32
	bufs, free             uint32
	lost, written, logLost uint32
	realLost               uint32
	thread                 uintptr
	fileOff, nameOff       uint32
	names                  [512]uint16
}
type eventHeader struct {
	size, typ      uint16
	flags, prop    uint16
	thread, pid    uint32
	stamp          int64
	provider       windows.GUID
	id             uint16
	ver, ch, lv, o uint8
	task           uint16
	keyword        uint64
	time           uint64
	activity       windows.GUID
}
type eventRecord struct {
	h       eventHeader
	context uint32
	extN    uint16
	dataN   uint16
	ext     uintptr
	data    unsafe.Pointer
	user    uintptr
}
type traceLogfile struct { // EVENT_TRACE_LOGFILEW, 64 Bit
	file, logger *uint16
	current      int64
	buffers      uint32
	mode         uint32
	event        [88]byte
	header       [280]byte
	bufferCb     uintptr
	size, filled uint32
	lost         uint32
	_            uint32
	recordCb     uintptr
	kernel       uint32
	_            uint32
	ctx          uintptr
}

func newProps() *traceProps {
	p := &traceProps{flags: 0x20000, client: 2, bufSize: 64, minBuf: 4, maxBuf: 16, mode: 0x100, flush: 1}
	p.size = uint32(unsafe.Sizeof(*p))
	p.nameOff = uint32(unsafe.Offsetof(p.names))
	return p
}
func stopSession() {
	n, _ := windows.UTF16PtrFromString(sessionName)
	p := newProps()
	controlTrace.Call(0, uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(p)), 1)
}

// watch liest die Ereignisse, bis stop gerufen wird. Ohne Adminrechte gibt es einen Fehler und nur direkte Zuordnung.
func (a *Apps) watch() (stop func(), err error) {
	stopSession() // Rest eines Absturzes
	n, _ := windows.UTF16PtrFromString(sessionName)
	p := newProps()
	var h uint64
	if r, _, _ := startTrace.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(p))); r != 0 {
		return nil, windows.Errno(r)
	}
	g, _ := windows.GUIDFromString("{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}")
	if r, _, _ := enableTrace.Call(uintptr(h), uintptr(unsafe.Pointer(&g)), 1, 4, 0, 0, 0, 0); r != 0 {
		stopSession()
		return nil, windows.Errno(r)
	}
	f := &traceLogfile{logger: n, mode: 0x100 | 0x10000000}
	f.recordCb = windows.NewCallback(func(e *eventRecord) uintptr {
		if e.h.id != 3006 || e.dataN < 6 {
			return 0
		}
		u := unsafe.Slice((*uint16)(e.data), int(e.dataN)/2)
		i := 0
		for i < len(u) && u[i] != 0 {
			i++
		}
		if i+2 >= len(u) {
			return 0
		}
		if s := normal(windows.UTF16ToString(u[:i])); s != "" {
			a.add(lookupEvent{name: s, typ: uint32(u[i+1]) | uint32(u[i+2])<<16, pid: e.h.pid, at: time.Unix(0, (e.h.stamp-116444736000000000)*100)})
		}
		return 0
	})
	t, _, e := openTrace.Call(uintptr(unsafe.Pointer(f)))
	if t == ^uintptr(0) {
		stopSession()
		return nil, e
	}
	a.mu.Lock()
	a.etw = true
	a.mu.Unlock()
	go func() {
		x := uint64(t)
		processTrace.Call(uintptr(unsafe.Pointer(&x)), 1, 0, 0)
		a.mu.Lock()
		a.etw = false
		a.mu.Unlock()
		_ = f.mode
	}()
	return func() { stopSession(); closeTrace.Call(t) }, nil
}
