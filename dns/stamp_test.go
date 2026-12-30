package main

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/ameshkov/dnsstamps"
	"github.com/miekg/dns"
)

// cs-dus6: Adresse in Klammern, ohne Port
const stampSix = "sdns://AQcAAAAAAAAAF1syMDAxOjRiYTA6ZmZlZDo3Njo6NTNdIDEzcq1ZVjLCQWuHLwmPhRvduWUoTGy-mk8ZCWQw26laHjIuZG5zY3J5cHQtY2VydC5jcnlwdG9zdG9ybS5pcw"

func noV6(t *testing.T) {
	old := hasV6
	hasV6 = func() bool { return false }
	t.Cleanup(func() { hasV6 = old })
}

func TestStampV6HasV4(t *testing.T) {
	was, _ := dnsstamps.NewServerStampFromString(stampSix)
	other := was
	other.ServerAddrStr = "[2a0d:5600:3:19::53]:8443"
	for _, c := range []struct {
		addr string
		boot []string
		want string
		six  bool
	}{
		{stampSix, nil, "89.163.221.181:443", true},
		{stampSix, []string{"2001:4ba0::1", "192.0.2.7"}, "192.0.2.7:443", true},
		{other.String(), []string{"192.0.2.7"}, "192.0.2.7:8443", true},
		{other.String(), nil, "", true},
		{"https://dns.example/dns-query", nil, "", false},
	} {
		alt, six := dnscryptV6(Upstream{Addr: c.addr, Bootstrap: c.boot})
		if six != c.six || (alt == "") != (c.want == "") {
			t.Fatalf("%v: %q %v", c, alt, six)
		}
		if alt == "" {
			continue
		}
		s, err := dnsstamps.NewServerStampFromString(alt)
		if err != nil || s.ServerAddrStr != c.want || string(s.ServerPk) != string(was.ServerPk) || s.ProviderName != was.ProviderName {
			t.Fatalf("%v: %+v %v", c, s, err)
		}
		if _, again := dnscryptV6(Upstream{Addr: alt}); again {
			t.Fatal("IPv4 stamp treated as IPv6")
		}
	}
}

func TestStampPairsAreValid(t *testing.T) {
	if len(stampV4()) < 100 {
		t.Fatal(len(stampV4()))
	}
	for six, four := range stampV4() {
		if six[0] != '[' {
			t.Fatal(six)
		}
		a, err := netip.ParseAddrPort(four)
		if err != nil {
			var b netip.Addr
			b, err = netip.ParseAddr(four)
			a = netip.AddrPortFrom(b, 443)
		}
		if err != nil || !a.Addr().Is4() || !public(a.Addr()) {
			t.Fatal(six, four, err)
		}
	}
}

func TestStampWithoutV4SaysWhy(t *testing.T) {
	noV6(t)
	s, _ := dnsstamps.NewServerStampFromString(stampSix)
	s.ServerAddrStr = "[2001:db8::53]:443" // Dokumentationsnetz, nie erreichbar
	r := newResolvers(func() []string { return nil })
	u := Upstream{ID: "six", Name: "six", Addr: s.String(), Policy: "none", On: true}
	p, err := r.make(u)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, _, err = r.one(ctx, p, question("example.com.", dns.TypeA)); safeReason(err) != "ipv6" {
		t.Fatalf("%v", err)
	}
}

// Echter Server; nur mit NETMONITOR_STAMP=1, weil die Firewall das Testprogramm erst freigeben muss.
func TestStampV6Real(t *testing.T) {
	if os.Getenv("NETMONITOR_STAMP") == "" {
		t.Skip("NETMONITOR_STAMP")
	}
	r := newResolvers(func() []string { return nil })
	var w benchRow
	for end := time.Now().Add(90 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Second) {
		w = r.bench(context.Background(), Upstream{ID: "dus", Name: "dus", Addr: stampSix, Policy: "none", On: true})
		if w.Warm >= 0 {
			t.Logf("%+v", w)
			return
		}
	}
	t.Fatalf("%+v", w)
}
