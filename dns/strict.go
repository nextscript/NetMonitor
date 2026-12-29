package main

import (
	"net/url"
	"slices"
	"strings"
)

// Eigenes DNS in Browsern und anderen Programmen umgeht den Filter. „Für alle Programme“ sperrt deshalb die Namen
// bekannter DNS-Server; ihre Adressen sperrt NetMonitor zusätzlich in der Firewall. Unbekannte DoH-Server sehen aus
// wie gewöhnliche Webseiten und lassen sich so nicht finden.
const canary = "use-application-dns.net" // Firefox lässt sein eigenes DNS aus, wenn es diesen Namen nicht gibt

var strictNames = func() map[string]bool {
	m := map[string]bool{canary: true}
	for _, p := range providers {
		for _, a := range []string{p.DoH, p.DoQ} {
			if u, err := url.Parse(a); err == nil && u.Hostname() != "" {
				m[u.Hostname()] = true
			}
		}
	}
	for _, n := range strings.Fields(`dns.google.com dns.nextdns.io doh.cleanbrowsing.org dns.mullvad.net base.dns.mullvad.net adblock.dns.mullvad.net extended.dns.mullvad.net family.dns.mullvad.net all.dns.mullvad.net
		dns.controld.com dns.adguard.com dns-family.adguard.com dns-unfiltered.adguard.com d.adguard-dns.com dns.alidns.com doh.pub dns.pub dns.digitale-gesellschaft.ch doh.libredns.gr dns.njal.la doh.applied-privacy.net
		dns.switch.ch dns.dnswarden.com dns.yandex.net dns.aa.net.uk wikimedia-dns.org doh.ffmuc.net dns.telekom.de joindns4.eu dns0.eu doh.xfinity.com doh.cox.net mask.icloud.com mask-h2.icloud.com`) {
		m[n] = true
	}
	return m
}()

func ownDNS(name string) bool {
	for {
		if strictNames[name] {
			return true
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return false
		}
		name = name[i+1:]
	}
}

// strictAddrs: nur Adressen, die allein DNS dienen; auf ihnen laufen keine anderen Webseiten.
func strictAddrs() []string {
	r := strings.Fields(`104.16.248.249 104.16.249.249 2606:4700::6810:f8f9 2606:4700::6810:f9f9 162.159.61.3 172.64.41.3 162.159.61.4 172.64.41.4 2803:f800:53::3 2803:f800:53::4 2a06:98c1:52::3 2a06:98c1:52::4
		185.228.168.10 185.228.168.168 194.242.2.2 194.242.2.3 194.242.2.4 194.242.2.5 194.242.2.6 194.242.2.9 2a07:e340::2 2a07:e340::3 2a07:e340::4 2a07:e340::5 2a07:e340::6 2a07:e340::9
		146.112.41.2 2620:119:fc::2 76.76.2.22 2606:1a40::22 2606:1a40::11 202.5.222.2 2400:ddc0:b000::2 223.5.5.5 223.6.6.6 2400:3200::1 2400:3200:baba::1 1.12.12.12 120.53.53.53
		185.95.218.42 185.95.218.43 2a05:fc84::42 2a05:fc84::43 130.59.31.248 130.59.31.251 2001:620:0:ff::2 2001:620:0:ff::3 86.54.11.1 86.54.11.201 2a13:1001::86:54:11:1 2a13:1001::86:54:11:201 45.90.28.0 45.90.30.0`)
	for _, p := range providers {
		r = append(append(append(r, p.V4...), p.V6...), p.Boot...)
	}
	slices.Sort(r)
	return slices.Compact(r)
}

// strict entscheidet über einen Namen; die eigene Whitelist geht vor. Den Hinweis an Firefox gibt es auch in einer
// Pause, sonst schaltet es in dieser Zeit sein eigenes DNS ein.
func strict(c *Config, name string, active bool, v func() Verdict) (Verdict, bool) {
	if !c.Strict || !ownDNS(name) || !active && name != canary {
		return Verdict{}, false
	}
	if x := v(); x.Reason == "user-allow" {
		return Verdict{}, false
	}
	return Verdict{Reason: "strict", Blocked: true, Rule: name, Cat: "other"}, true
}
