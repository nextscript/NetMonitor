package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/sys/windows"
)

// Speicherstände: CBOR in einer Hülle (Kennung, Art, Formatversion, Nutzdaten), mit Zstandard gepackt.
const (
	vaultID     = "netmonitor"
	vaultFormat = 1
	ext         = ".cbor.zst"
)

type vaultFile struct {
	ID     string          `cbor:"id"`
	Kind   string          `cbor:"kind"`
	Format int             `cbor:"format"`
	Data   cbor.RawMessage `cbor:"data"`
}

// kind nennt die Art und wie groß die entpackten Daten höchstens werden dürfen.
type kind struct {
	name string
	most int64
}

var (
	kindAdblock  = kind{"adblock", 16 << 20}
	kindMeta     = kind{"lists-meta", 16 << 20}
	kindStats    = kind{"dns-stats", 64 << 20}
	kindAdapters = kind{"dns-adapters", 1 << 20}
	kindLog      = kind{"dns-log", 256 << 20}
	kindJournal  = kind{"migration", 16 << 20}
)

var (
	cborOut, _  = cbor.EncOptions{Sort: cbor.SortCoreDeterministic}.EncMode()
	cborIn, _   = cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, MaxArrayElements: 1 << 24, MaxMapPairs: 1 << 22}.DecMode()
	zstdOut, _  = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1), zstd.WithEncoderCRC(true))
	errDamaged  = errors.New("damaged")
	errNewer    = errors.New("newer format")
	errTooLarge = errors.New("too large")
	errPrevious = errors.New("previous state") // der letzte Stand war unlesbar, der davor gilt
)

func pack(k kind, v any) ([]byte, error) {
	d, err := cborOut.Marshal(v)
	if err != nil {
		return nil, err
	}
	b, err := cborOut.Marshal(vaultFile{vaultID, k.name, vaultFormat, d})
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > k.most {
		return nil, errTooLarge
	}
	return zstdOut.EncodeAll(b, nil), nil
}

// unzip entpackt höchstens most Bytes, egal, was die Datei über ihre Größe behauptet.
func unzip(b []byte, most int64) ([]byte, error) {
	r, err := zstd.NewReader(bytes.NewReader(b), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(64<<20))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	d, err := io.ReadAll(io.LimitReader(r, most+1))
	if int64(len(d)) > most {
		return d, errTooLarge
	}
	return d, err
}
func unpack(b []byte, k kind, v any) error {
	if len(b) == 0 {
		return errDamaged
	}
	d, err := unzip(b, k.most)
	if err != nil {
		return fmt.Errorf("%w: %v", errDamaged, err)
	}
	var f vaultFile
	if err = cborIn.Unmarshal(d, &f); err != nil { // lehnt auch angehängte Daten ab
		return fmt.Errorf("%w: %v", errDamaged, err)
	}
	if f.ID != vaultID || f.Kind != k.name {
		return fmt.Errorf("%w: %q", errDamaged, f.Kind)
	}
	if f.Format != vaultFormat {
		return errNewer
	}
	if err = cborIn.Unmarshal(f.Data, v); err != nil {
		return fmt.Errorf("%w: %v", errDamaged, err)
	}
	return nil
}
func lastOf(path string) string { return strings.TrimSuffix(path, ext) + ".last" + ext }

// put schreibt nur, wenn sich etwas geändert hat, und hebt den vorigen lesbaren Stand auf.
func put(path string, k kind, v any) error {
	b, err := pack(k, v)
	if err != nil {
		return err
	}
	if old, e := os.ReadFile(path); e == nil {
		if bytes.Equal(old, b) {
			return nil
		}
		var x cbor.RawMessage
		if unpack(old, k, &x) == nil {
			if err = writeFile(lastOf(path), old); err != nil {
				return err
			}
		}
	}
	return writeFile(path, b)
}

// get liest einen Stand. Ist er defekt, kommt er beiseite, und der vorige gilt; der Fehler nennt dann trotzdem die Ursache.
// found ist nur wahr, wenn v brauchbare Daten enthält. good prüft den Inhalt.
func get[T any](path string, k kind, v *T, good func(*T) error) (found bool, err error) {
	try := func(p string) error {
		b, e := os.ReadFile(p)
		if e != nil {
			return e
		}
		var x T
		if e = unpack(b, k, &x); e == nil && good != nil {
			e = good(&x)
		}
		if e == nil {
			*v = x
		}
		return e
	}
	if err = try(path); err == nil {
		return true, nil
	}
	missing := errors.Is(err, os.ErrNotExist)
	if !missing && !errors.Is(err, os.ErrPermission) {
		_ = os.Rename(path, strings.TrimSuffix(path, ext)+".defekt"+ext) // nie überschreiben
	}
	if e := try(lastOf(path)); e == nil {
		if missing {
			err = errors.New("missing, previous state used")
		}
		return true, err
	}
	if missing {
		return false, nil
	}
	return false, err
}

// ---- Verlauf: je Bündel ein eigener Zstandard-Rahmen mit CBOR-Einträgen hintereinander

func appendLog(path string, l []*Entry) error {
	var b []byte
	if s, err := os.Stat(path); err != nil || s.Size() == 0 {
		h, _ := cborOut.Marshal(vaultFile{vaultID, kindLog.name, vaultFormat, cbor.RawMessage{0xf6}})
		b = h
	}
	for _, e := range l {
		x, err := cborOut.Marshal(e)
		if err != nil {
			return err
		}
		b = append(b, x...)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(zstdOut.EncodeAll(b, nil))
	return errors.Join(err, f.Close())
}

// readLog liest, so weit es geht; ein abgerissenes Ende kostet nur das letzte Bündel.
func readLog(path string) (l []*Entry, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	d, err := unzip(b, kindLog.most)
	var h vaultFile
	rest, e := cborIn.UnmarshalFirst(d, &h)
	if e != nil || h.ID != vaultID || h.Kind != kindLog.name || h.Format != vaultFormat {
		return nil, errDamaged
	}
	for len(rest) > 0 {
		x := &Entry{}
		if rest, e = cborIn.UnmarshalFirst(rest, x); e != nil {
			return l, errDamaged
		}
		if x.T > 0 {
			l = append(l, x)
		}
	}
	return l, err
}

// ---- Einmalige Umstellung der alten JSON-Dateien

type moved struct {
	From   string `cbor:"from"`
	To     string `cbor:"to"`
	Size   int64  `cbor:"size"`
	Sum    []byte `cbor:"sha256"`
	Packed int64  `cbor:"packed"`
	Result string `cbor:"result"` // ok, kept (es gab schon einen gültigen neuen Stand), broken
}
type journal struct {
	State  string  `cbor:"state"` // write, move, done
	At     int64   `cbor:"at"`
	Starts int     `cbor:"starts"` // geprüfte Neustarts danach
	Files  []moved `cbor:"files"`
}

func journalFile(dir string) string { return filepath.Join(dir, "migration"+ext) }
func archiveDir(dir string) string  { return dir + "-altbestand" }

// migrated: Die Umstellung ist durch; alte Dateien zählen nicht mehr.
func migrated(dir string) bool {
	var j journal
	ok, _ := get(journalFile(dir), kindJournal, &j, nil)
	return ok && j.State != "write"
}

// legacy liest einen alten Stand, solange die Umstellung nicht abgeschlossen ist, etwa bei vollem Datenträger.
func legacy(dir, name string) []byte {
	if migrated(dir) {
		return nil
	}
	b, _ := os.ReadFile(filepath.Join(dir, name))
	return b
}

// brokenOld: Eine alte Datei war unlesbar und liegt unverändert im Altbestand.
func brokenOld(dir, name string) error {
	var j journal
	_, _ = get(journalFile(dir), kindJournal, &j, nil)
	for _, m := range j.Files {
		if m.From == name && m.Result == "broken" && j.Starts == 0 {
			return errDamaged
		}
	}
	return nil
}
func lockDir(dir string) (func(), error) {
	p, _ := windows.UTF16PtrFromString(filepath.Join(dir, "migration.lock"))
	for i := 0; ; i++ {
		h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_FLAG_DELETE_ON_CLOSE, 0)
		if err == nil {
			return func() { _ = windows.CloseHandle(h) }, nil
		}
		if i >= 40 {
			return nil, err
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// migrate wandelt alle bekannten alten Dateien um, liest sie zur Probe zurück und räumt erst dann die alten beiseite.
// Ein Fehler lässt die alten Dateien liegen; der nächste Start setzt fort.
func migrate(dir string) error {
	if _, err := os.Stat(dir); err != nil {
		return nil
	}
	free, err := lockDir(dir)
	if err != nil {
		return err
	}
	defer free()
	var j journal
	if ok, _ := get(journalFile(dir), kindJournal, &j, nil); !ok {
		j = journal{State: "write", At: time.Now().UnixMilli()}
	}
	if j.State == "done" {
		return nil
	}
	if j.State == "write" {
		names := []string{}
		for _, n := range []string{"config.json", "adapters.json", "stats.json", "lists/meta.json"} {
			if _, e := os.Stat(filepath.Join(dir, n)); e == nil {
				names = append(names, n)
			}
		}
		logs, _ := filepath.Glob(filepath.Join(dir, "log", "*.jsonl"))
		sort.Strings(logs)
		for _, p := range logs {
			names = append(names, "log/"+filepath.Base(p))
		}
		j.Files = nil
		if len(names) > 0 {
			if err = put(journalFile(dir), kindJournal, j); err != nil {
				return err
			}
		}
		for _, n := range names {
			m, e := convert(dir, n)
			if e != nil {
				return fmt.Errorf("%s: %w", n, e)
			}
			j.Files = append(j.Files, m)
		}
		j.State = "move"
		if len(names) == 0 {
			j.State = "done"
		}
		if err = put(journalFile(dir), kindJournal, j); err != nil {
			return err
		}
	}
	if j.State == "move" {
		for _, m := range j.Files {
			from, to := filepath.Join(dir, m.From), filepath.Join(archiveDir(dir), m.From)
			if _, e := os.Stat(from); e != nil {
				continue // schon verschoben
			}
			if err = os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
				return err
			}
			if _, e := os.Stat(to); e == nil { // nichts überschreiben
				to = fmt.Sprintf("%s.%d", to, time.Now().UnixNano())
			}
			if err = os.Rename(from, to); err != nil {
				return err
			}
		}
		j.State = "done"
		return put(journalFile(dir), kindJournal, j)
	}
	return nil
}

func oldConfig(b []byte) (*Config, error) {
	c := defaults()
	c.Walls = ""
	if err := json.Unmarshal(b, c); err != nil {
		return nil, err
	}
	c.fill()
	c.adoptWalls()
	c.absorb()
	if c.BlockMode == "zero" && !strings.Contains(string(b), `"blockTTL"`) { // Stand vor dem Sperrmodus „Standard“; dort hieß er so
		c.BlockMode = "default"
	}
	return c, c.check()
}

// same schreibt v, liest es über den üblichen Weg zurück und vergleicht.
func same[T any](path string, k kind, v *T) error {
	if err := put(path, k, v); err != nil {
		return err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	x := new(T)
	if err = unpack(b, k, x); err != nil {
		return err
	}
	a, _ := cborOut.Marshal(v)
	c, _ := cborOut.Marshal(x)
	if !bytes.Equal(a, c) {
		return errors.New("read back differs")
	}
	return nil
}

func convert(dir, name string) (m moved, err error) {
	from := filepath.Join(dir, name)
	b, err := os.ReadFile(from)
	if err != nil {
		return m, err
	}
	to := map[string]string{"config.json": "adblock" + ext, "adapters.json": "adapters" + ext, "stats.json": "stats" + ext, "lists/meta.json": "lists/meta" + ext}[name]
	if to == "" {
		to = strings.TrimSuffix(name, ".jsonl") + ext
	}
	path := filepath.Join(dir, to)
	sum := sha256.Sum256(b)
	m = moved{From: name, To: to, Size: int64(len(b)), Sum: sum[:], Result: "ok"}
	defer func() {
		if s, e := os.Stat(path); e == nil {
			m.Packed = s.Size()
		}
	}()
	broken := func() (moved, error) { m.Result = "broken"; return m, nil } // bleibt im Altbestand erhalten
	have := func(k kind, v any) bool {
		o, e := os.ReadFile(path)
		if e == nil && unpack(o, k, v) == nil {
			m.Result = "kept"
			return true
		}
		return false
	}
	switch name {
	case "config.json":
		if have(kindAdblock, &Config{}) {
			return m, nil
		}
		c, e := oldConfig(b)
		if e != nil {
			return broken()
		}
		return m, same(path, kindAdblock, c)
	case "adapters.json":
		var v []owned
		if have(kindAdapters, &v) {
			return m, nil
		}
		if json.Unmarshal(b, &v) != nil {
			return broken()
		}
		return m, same(path, kindAdapters, &v)
	case "stats.json":
		v := storeFile{}
		if have(kindStats, &v) {
			return m, nil
		}
		if json.Unmarshal(b, &v) != nil {
			return broken()
		}
		return m, same(path, kindStats, &v)
	case "lists/meta.json":
		v := map[string]*listMeta{}
		if have(kindMeta, &v) {
			return m, nil
		}
		if json.Unmarshal(b, &v) != nil {
			return broken()
		}
		return m, same(path, kindMeta, &v)
	}
	l := oldLog(b)
	if o, e := readLog(path); e == nil && len(o) >= len(l) {
		m.Result = "kept"
		return m, nil
	}
	_ = os.Remove(path) // halb geschrieben, die Quelle liegt noch da
	if err = appendLog(path, l); err != nil {
		return m, err
	}
	o, err := readLog(path)
	if err == nil && (len(o) != len(l) || len(l) > 0 && !reflect.DeepEqual(o, l)) {
		err = errors.New("read back differs")
	}
	return m, err
}
func oldLog(b []byte) (l []*Entry) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		e := &Entry{}
		if json.Unmarshal(sc.Bytes(), e) == nil && e.T > 0 {
			l = append(l, e)
		}
	}
	return
}

// restarted merkt sich, dass der neue Stand nach einem Neustart lesbar war; erst dann darf der alte weg.
func restarted(dir string) {
	var j journal
	if ok, err := get(journalFile(dir), kindJournal, &j, nil); ok && err == nil && j.State == "done" && j.Starts < 1 {
		j.Starts++
		_ = put(journalFile(dir), kindJournal, j)
	}
}

// oldBytes: Größe des Altbestands, 0 wenn es keinen gibt oder er noch gebraucht werden könnte.
func oldBytes(dir string) (n int64) {
	var j journal
	if ok, _ := get(journalFile(dir), kindJournal, &j, nil); !ok || j.State != "done" || j.Starts < 1 {
		return 0
	}
	_ = filepath.WalkDir(archiveDir(dir), func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if i, e := d.Info(); e == nil {
				n += i.Size()
			}
		}
		return nil
	})
	return
}
func cleanOld(dir string) error {
	if oldBytes(dir) == 0 {
		return nil
	}
	return os.RemoveAll(archiveDir(dir))
}
