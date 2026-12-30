package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
)

var kindFilterIndex = kind{"filter-index", 512 << 20}

type indexEntry struct {
	Off uint32 `cbor:"off"`
	N   uint8  `cbor:"n"`
	Set uint32 `cbor:"set"`
}
type indexRegex struct {
	Src   string `cbor:"src"`
	List  int    `cbor:"list"`
	Allow bool   `cbor:"allow"`
}
type filterIndex struct {
	Key   [32]byte     `cbor:"key"`
	Lists []List       `cbor:"lists"`
	Stats []listStat   `cbor:"stats"`
	Blob  []byte       `cbor:"blob"`
	Ents  []indexEntry `cbor:"ents"`
	Idx   []uint32     `cbor:"idx"`
	Sets  []masks      `cbor:"sets"`
	Regex []indexRegex `cbor:"regex"`
	Block listSet      `cbor:"block"`
	White listSet      `cbor:"white"`
	Count int          `cbor:"count"`
}

func (l *Lists) indexFile() string { return filepath.Join(l.dir, "filter"+ext) }
func (l *Lists) indexSeal() string { return filepath.Join(l.dir, "filter.dpapi") }

// Only list inputs that affect filter decisions belong in the key. Update
// timestamps and transient errors must not invalidate an otherwise good index.
func (l *Lists) indexKey(c *Config) [32]byte {
	type input struct {
		List List
		Hash string
		Size int
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var inputs []input
	for _, li := range c.Lists {
		if !li.On {
			continue
		}
		x := input{List: li}
		if m := l.meta[li.ID]; m != nil {
			x.Hash, x.Size = m.Hash, m.Size
		}
		inputs = append(inputs, x)
	}
	b, _ := json.Marshal(inputs)
	return sha256.Sum256(b)
}

func (l *Lists) loadIndex(c *Config) *Filter {
	if !l.trusted.Load() {
		return nil
	}
	info, err := os.Stat(l.indexFile())
	if err != nil || info.Size() > 160<<20 {
		return nil
	}
	b, err := os.ReadFile(l.indexFile())
	if err != nil || len(b) > 160<<20 {
		return nil
	}
	seal, err := os.ReadFile(l.indexSeal())
	if err != nil {
		return nil
	}
	digest, err := protectedDigest(seal, false)
	sum := sha256.Sum256(b)
	if err != nil || !bytes.Equal(digest, sum[:]) {
		return nil
	}
	var d filterIndex
	if unpack(b, kindFilterIndex, &d) != nil || d.Key != l.indexKey(c) || len(d.Lists) != len(d.Stats) || len(d.Sets) == 0 || len(d.Idx) == 0 || len(d.Idx)&(len(d.Idx)-1) != 0 {
		return nil
	}
	for _, e := range d.Ents {
		if uint64(e.Off)+uint64(e.N) > uint64(len(d.Blob)) || int(e.Set) >= len(d.Sets) {
			return nil
		}
	}
	for _, id := range d.Idx {
		if int(id) > len(d.Ents) {
			return nil
		}
	}
	free := false
	for _, id := range d.Idx {
		if id == 0 {
			free = true
			break
		}
	}
	if !free {
		return nil
	}
	f := newFilter()
	f.t.blob, f.t.idx, f.t.sets, f.t.ents = d.Blob, d.Idx, d.Sets, make([]entry, len(d.Ents))
	for i, e := range d.Ents {
		f.t.ents[i] = entry{e.Off, e.N, e.Set}
	}
	f.t.ids = nil
	f.lists, f.stats, f.block, f.white, f.Count = d.Lists, d.Stats, d.Block, d.White, d.Count
	for _, x := range d.Regex {
		if x.List < 0 || x.List >= len(d.Lists) {
			return nil
		}
		re, err := regexp.Compile(x.Src)
		if err != nil {
			return nil
		}
		f.regex = append(f.regex, listRegex{re, x.Src, x.List, x.Allow})
	}
	return f
}

func (l *Lists) saveIndex(c *Config, f *Filter) error {
	if !l.trusted.Load() || f == nil {
		return errors.New("untrusted filter index")
	}
	d := filterIndex{Key: l.indexKey(c), Lists: f.lists, Stats: f.stats, Blob: f.t.blob, Idx: f.t.idx, Sets: f.t.sets, Block: f.block, White: f.white, Count: f.Count}
	d.Ents = make([]indexEntry, len(f.t.ents))
	for i, e := range f.t.ents {
		d.Ents[i] = indexEntry{e.off, e.n, e.set}
	}
	for _, x := range f.regex {
		d.Regex = append(d.Regex, indexRegex{x.src, x.list, x.allow})
	}
	b, err := pack(kindFilterIndex, d)
	if err != nil || len(b) > 160<<20 {
		return errors.New("filter index too large")
	}
	sum := sha256.Sum256(b)
	seal, err := protectedDigest(sum[:], true)
	if err != nil {
		return err
	}
	if err = writeFile(l.indexFile(), b); err != nil {
		return err
	}
	return writeFile(l.indexSeal(), seal)
}
