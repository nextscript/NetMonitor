package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func oldStock(t *testing.T) (string, *Config) {
	dir := filepath.Join(t.TempDir(), "dns")
	c := defaults()
	c.Version, c.On, c.Own, c.CacheMB, c.TTLMin = 42, true, "# Notiz\n||b.example^\n||a.example^\n@@||a.example^\n", 128, 0
	c.Upstreams = []Upstream{{ID: "u", Name: "Ä", Addr: "1.1.1.1", Policy: "none", On: true}}
	c.Zones = []Zone{{"firma.example", []string{"10.0.0.53"}}}
	c.Lists[0].On = false
	w := func(name string, v any) {
		b, _ := json.MarshalIndent(v, "", " ")
		must(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700))
		must(t, os.WriteFile(filepath.Join(dir, name), b, 0o600))
	}
	w("config.json", c)
	w("adapters.json", []owned{{GUID: "{g}", Name: "Ethernet", Old4: "192.0.2.1", Set4: "127.0.0.1", At: 5}})
	w("stats.json", storeFile{Hour: []*Bucket{{T: time.Now().Unix() / 3600 * 3600, Total: 7, Lat: map[int]uint32{3: 4}}}, Hits: map[string]int64{"r": 9}})
	w("lists/meta.json", map[string]*listMeta{"x": {ETag: `"e"`, Size: 5, Next: 77}})
	must(t, os.WriteFile(filepath.Join(dir, "lists", "x.txt"), []byte("||x.example^\n"), 0o600))
	must(t, os.MkdirAll(filepath.Join(dir, "log"), 0o700))
	l := ""
	for i := range 3 {
		b, _ := json.Marshal(Entry{T: time.Now().UnixMilli() + int64(i), Name: "n.example", Result: "allowed", Ms: 1.5})
		l += string(b) + "\n"
	}
	must(t, os.WriteFile(filepath.Join(dir, "log", time.Now().UTC().Format("2006010215")+".jsonl"), []byte(l), 0o600))
	return dir, c
}
func jsonFiles(dir string) (n int) {
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
		if d != nil && !d.IsDir() && strings.Contains(filepath.Base(p), ".json") {
			n++
		}
		return nil
	})
	return
}
func TestMigrate(t *testing.T) { // alte JSON-Dateien: einmal umwandeln, nichts verlieren, dann beiseite
	t.Parallel()
	dir, c := oldStock(t)
	check := func() {
		t.Helper()
		n, err := loadConfig(dir)
		eq(t, err, nil)
		eq(t, reflect.DeepEqual(n, c), true)
		s := newSwitcher(dir)
		eq(t, len(s.own), 1)
		eq(t, s.own[0].Old4, "192.0.2.1")
		h := &Hits{}
		st := newStore(dir, h, true, 24)
		eq(t, len(st.log), 3)
		eq(t, st.log[2].Ms, 1.5)
		eq(t, st.hour[0].Lat[3], uint32(4))
		eq(t, h.of("r").Load(), int64(9))
		l := newLists(dir, nil, func() *Config { return c }, h, func() {})
		eq(t, l.meta["x"].Next, int64(77))
	}
	check() // newSwitcher stellt um
	eq(t, jsonFiles(dir), 0)
	eq(t, jsonFiles(archiveDir(dir)), 5)
	eq(t, oldBytes(dir), int64(0), "erst nach einem geprüften Neustart")
	before, _ := os.ReadFile(filepath.Join(dir, "adblock"+ext))
	must(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"schema":1,"filter":false}`), 0o600)) // später abgelegt: zählt nicht
	must(t, migrate(dir))
	restarted(dir)
	check()
	after, _ := os.ReadFile(filepath.Join(dir, "adblock"+ext))
	eq(t, string(after), string(before))
	eq(t, oldBytes(dir) > 0, true)
	must(t, cleanOld(dir))
	eq(t, jsonFiles(archiveDir(dir)), 0)
	check()
}
func TestMigrateInterrupted(t *testing.T) { // Abbruch vor dem Statuswechsel, unlesbare Quelle, fehlender Platz
	t.Parallel()
	dir, c := oldStock(t)
	must(t, os.MkdirAll(filepath.Join(dir, "stats"+ext, "x"), 0o700)) // Schreiben scheitert
	eq(t, migrate(dir) != nil, true)
	eq(t, jsonFiles(dir), 5, "alles noch da")
	n, err := loadConfig(dir)
	eq(t, err, nil)
	eq(t, reflect.DeepEqual(n, c), true)
	h := &Hits{}
	eq(t, len(newStore(dir, h, true, 24).log), 3)
	eq(t, h.of("r").Load(), int64(9), "gilt aus dem alten Stand weiter")
	must(t, os.RemoveAll(filepath.Join(dir, "stats"+ext)))
	must(t, migrate(dir))
	eq(t, jsonFiles(dir), 0)
	eq(t, len(newStore(dir, h, true, 24).log), 3, "nichts doppelt")

	dir, _ = oldStock(t)
	must(t, os.WriteFile(filepath.Join(dir, "config.json"), []byte("{kaputt"), 0o600))
	must(t, migrate(dir))
	_, err = loadConfig(dir)
	eq(t, err != nil, true, "wird gemeldet")
	b, _ := os.ReadFile(filepath.Join(archiveDir(dir), "config.json"))
	eq(t, string(b), "{kaputt")
}
func TestVault(t *testing.T) { // defekte Dateien werden erkannt, der vorige Stand gilt
	t.Parallel()
	dir := t.TempDir()
	p := filepath.Join(dir, "adblock"+ext)
	a, b := defaults(), defaults()
	a.Own, b.Own = "a.example\n", "b.example\n"
	must(t, put(p, kindAdblock, a))
	must(t, put(p, kindAdblock, b))
	good, _ := os.ReadFile(p)
	other, _ := pack(kindMeta, map[string]int{})
	newer, _ := cborOut.Marshal(vaultFile{vaultID, "adblock", 2, []byte{0xa0}})
	kaputt := append([]byte{}, good...)
	kaputt[len(kaputt)/2] ^= 0xff
	bomb, _ := pack(kind{"adblock", 1 << 40}, map[string]string{"own": strings.Repeat("a", 20<<20)})
	for name, x := range map[string][]byte{"leer": {}, "abgeschnitten": good[:len(good)-3], "angehängt": append(append([]byte{}, good...), 1, 2, 3), "gekippt": kaputt, "JSON": []byte(`{"schema":1}`), "fremd": other, "neuer": zstdOut.EncodeAll(newer, nil), "riesig": bomb} {
		must(t, os.WriteFile(p, x, 0o600))
		c, err := loadConfig(dir)
		eq(t, err != nil, true, name)
		eq(t, c.Own, "a.example\n", name)
		_, err = os.Stat(p)
		eq(t, os.IsNotExist(err), true, name)
	}
	l := filepath.Join(dir, "l"+ext)
	must(t, appendLog(l, []*Entry{{T: 1, Name: "a"}}))
	must(t, appendLog(l, []*Entry{{T: 2, Name: "b"}}))
	x, _ := os.ReadFile(l)
	must(t, os.WriteFile(l, x[:len(x)-2], 0o600))
	e, err := readLog(l)
	eq(t, err != nil, true)
	eq(t, len(e), 1)
	eq(t, e[0].Name, "a")
	var f *Fail
	c := defaults()
	c.Lists[2].URL = "http://x"
	f, _ = c.check().(*Fail)
	eq(t, f.Path, "lists[2]")
}
func TestRealAdblock(t *testing.T) { // Abnahme mit einem echten Stand: NM_ADBLOCK zeigt auf die alte lesbare Kopie
	src := os.Getenv("NM_ADBLOCK")
	if src == "" {
		t.Skip("NM_ADBLOCK fehlt")
	}
	b, err := os.ReadFile(src)
	must(t, err)
	var o struct {
		Settings             map[string]any
		Blacklist, Whitelist []map[string]any
		Rules                []string
	}
	must(t, json.Unmarshal(b, &o))
	m := o.Settings
	m["schema"], m["own"], m["lists"] = 1, strings.Join(o.Rules, "\n")+"\n", append(o.Blacklist, o.Whitelist...)
	dir := filepath.Join(t.TempDir(), "dns")
	must(t, os.MkdirAll(dir, 0o700))
	raw, _ := json.MarshalIndent(m, "", " ")
	must(t, os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600))
	want, err := oldConfig(raw)
	must(t, err)
	must(t, migrate(dir))
	c, err := loadConfig(dir)
	must(t, err)
	eq(t, reflect.DeepEqual(c, want), true)
	allow := 0
	for _, l := range c.Lists {
		if l.Allow {
			allow++
		}
	}
	s, _ := os.Stat(filepath.Join(dir, "adblock"+ext))
	t.Logf("%d Sperrlisten, %d Erlaubnislisten, %d eigene Regeln, %d Einstellungen, %d -> %d Bytes", len(c.Lists)-allow, allow, parseOwn(c.Own).Rules, len(o.Settings)-3, len(raw), s.Size())
}
