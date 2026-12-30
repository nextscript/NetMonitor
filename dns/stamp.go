package main

import (
	"context"
	_ "embed"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/ameshkov/dnsstamps"
	"github.com/miekg/dns"
)

//go:embed stampv4.txt
var stampPairs string

var stampV4 = sync.OnceValue(func() map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(stampPairs, "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] != "#" {
			m[f[0]] = f[1]
		}
	}
	return m
})

// dnscryptV6 meldet, ob u ein DNSCrypt-Stamp mit IPv6-Adresse ist. alt ist derselbe Stamp mit einer IPv4-Adresse des
// Servers: eine eingetragene geht vor, sonst die bekannte aus dem Katalog; leer, wenn es keine gibt.
// Schlüssel und Anbietername bleiben, ein fremder Server fällt also bei der Prüfung des Zertifikats durch.
func dnscryptV6(u Upstream) (alt string, six bool) {
	if !strings.HasPrefix(u.Addr, "sdns://") {
		return "", false
	}
	s, err := dnsstamps.NewServerStampFromString(u.Addr)
	if err != nil || s.Proto != dnsstamps.StampProtoTypeDNSCrypt {
		return "", false
	}
	a, err := netip.ParseAddrPort(s.ServerAddrStr)
	if err != nil || !a.Addr().Is6() || a.Addr().Is4In6() {
		return "", false
	}
	_, port, _ := net.SplitHostPort(s.ServerAddrStr)
	v4 := ""
	for _, b := range u.Bootstrap {
		if x, err := netip.ParseAddr(b); err == nil && x.Is4() {
			v4 = net.JoinHostPort(b, port)
			break
		}
	}
	if v4 == "" {
		k := a.String()
		if port == "443" {
			k = "[" + a.Addr().String() + "]"
		}
		if v4 = stampV4()[k]; v4 == "" {
			return "", true
		}
	}
	s.ServerAddrStr = v4
	return s.String(), true
}

// onlyV6 nennt den Grund, wenn ein Server nur über IPv6 erreichbar ist und dieses Netz keins hat.
type onlyV6 struct{ upstream.Upstream }

func (o onlyV6) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	m, err := o.Upstream.Exchange(ctx, q)
	if err != nil && ctx.Err() == nil && !hasV6() {
		return nil, fail("ipv6", err)
	}
	return m, err
}
