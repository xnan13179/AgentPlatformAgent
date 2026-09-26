package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsProtectedStateAtomicReplaceAndProcessLock(t *testing.T) {
	store := newStorage(t.TempDir())
	value := map[string]string{"secret": "synthetic-credential-never-plaintext"}
	if e := store.save("profile.bin", value); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(filepath.Join(store.Dir, "profile.bin"))
	if e != nil || bytes.Contains(raw, []byte(value["secret"])) {
		t.Fatal("credential not protected", e)
	}
	value["secret"] = "changed-synthetic-credential"
	if e = store.save("profile.bin", value); e != nil {
		t.Fatal(e)
	}
	var restored map[string]string
	if e = store.load("profile.bin", &restored); e != nil || restored["secret"] != value["secret"] {
		t.Fatal("state replace/restore failed", e)
	}
	unlock, e := acquireLock(filepath.Join(store.Dir, "agent.lock"))
	if e != nil {
		t.Fatal(e)
	}
	if second, err := acquireLock(filepath.Join(store.Dir, "agent.lock")); err == nil {
		second()
		t.Fatal("second agent acquired same directory")
	}
	unlock()
	unlock, e = acquireLock(filepath.Join(store.Dir, "agent.lock"))
	if e != nil {
		t.Fatal(e)
	}
	unlock()
}
