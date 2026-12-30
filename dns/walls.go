package main

import "strings"

// Manche Seiten laden ein Skript nur, um einen Werbeblocker zu bemerken: Kommt es nicht an, sperren sie den Inhalt oder
// leiten um (bild.de auf /adblockwall.html). Im DNS lässt sich die Seite selbst nicht ändern, wohl aber dafür sorgen,
// dass die Prüfung gelingt. Dieselben Namen nimmt auch AdGuard aus seinem DNS-Filter heraus
// (AdGuardSDNSFilter, Filters/exclusions.txt und exceptions.txt).
const (
	wallsOff    = "off"
	wallsNormal = "normal" // nur Server, die allein der Erkennung dienen; die Werbung selbst bleibt gesperrt
	wallsStrong = "strong" // dazu die häufigsten Köder; dabei erfährt etwa Google wieder von Seitenaufrufen
)

// Samt Subdomains.
var wallNames = nameSet(`html-load.com content-loader.com css-load.com 07c225f3.online f97ae142.online 22d2d4d9-0c15-4a3a-9562-384f2c100146.xyz`)

// Genau diese Namen: www3.doubleclick.net ist nur ein Köder; auf ads.adthrive.com liegt die Prüfung vieler Blogs, und ohne
// sie laden diese Seiten endlos neu. Deren Anzeigen kommen von anderen, weiter gesperrten Servern.
var wallExact = nameSet(`www3.doubleclick.net ads.adthrive.com`)

// Köder, die auch Werbeskripte ausliefern. Die Server, von denen die Anzeigen kommen, bleiben gesperrt.
var wallBaits = nameSet(`pagead2.googlesyndication.com ad-delivery.net adblockanalytics.com`)

func nameSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields(s) {
		m[n] = true
	}
	return m
}

// wall nennt den Eintrag, wegen dem ein Name trotz Sperrliste erreichbar bleibt.
func wall(mode, name string) string {
	if mode != wallsNormal && mode != wallsStrong {
		return ""
	}
	if wallExact[name] || mode == wallsStrong && wallBaits[name] {
		return name
	}
	for s := name; ; {
		if wallNames[s] {
			return s
		}
		i := strings.IndexByte(s, '.')
		if i < 0 {
			return ""
		}
		s = s[i+1:]
	}
}

func (f *Filter) withWalls(mode string) *Filter {
	n := *f
	n.walls = mode
	return &n
}

// adoptWalls ergänzt Einstellungen aus der Zeit vor dieser Funktion, einmalig: Danach ist walls gesetzt.
func (c *Config) adoptWalls() {
	if c.Walls != "" {
		return
	}
	c.Walls = wallsNormal
	blocks := false
	for _, l := range c.Lists {
		blocks = blocks || l.On && !l.Allow && !l.Classify
	}
	for _, b := range builtinLists {
		if b.ID != wallList || c.list(b.ID) != nil {
			continue
		}
		for _, l := range c.Lists {
			if listKey(l.URL) == listKey(b.URL) {
				return // schon selbst eingetragen
			}
		}
		b.On = blocks
		c.Lists = append(c.Lists, b)
	}
}
