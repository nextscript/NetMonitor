package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The list manifest is authenticated with Windows DPAPI under the service
// account. A digest stored beside a list would not detect a forged manifest.
func protectedDigest(b []byte, protect bool) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("empty integrity record")
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var out windows.DataBlob
	var err error
	if protect {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	runtime.KeepAlive(b)
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

func (l *Lists) integrityFile() string { return filepath.Join(l.dir, "meta.dpapi") }

func (l *Lists) verifyManifest() bool {
	plain, err := json.Marshal(l.meta)
	if err != nil {
		return false
	}
	want := sha256.Sum256(plain)
	sealed, err := os.ReadFile(l.integrityFile())
	if errors.Is(err, os.ErrNotExist) {
		// A missing seal beside stored metadata could also mean that an
		// attacker deleted it. Only a genuinely empty installation can
		// establish a new trust root automatically.
		if _, e := os.Stat(filepath.Join(l.dir, "meta"+ext)); e == nil {
			return false
		} else if !errors.Is(e, os.ErrNotExist) {
			return false
		}
		if len(l.meta) != 0 {
			return false
		}
		files, e := filepath.Glob(filepath.Join(l.dir, "*.txt"))
		if e != nil || len(files) != 0 {
			return false
		}
		return l.sealManifest() == nil
	}
	if err != nil {
		return false
	}
	got, err := protectedDigest(sealed, false)
	return err == nil && bytes.Equal(got, want[:])
}

func (l *Lists) sealManifest() error {
	plain, err := json.Marshal(l.meta)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(plain)
	sealed, err := protectedDigest(digest[:], true)
	if err != nil {
		return err
	}
	return writeFile(l.integrityFile(), sealed)
}
