package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type Storage struct {
	Dir  string
	Seal func([]byte) ([]byte, error)
	Open func([]byte) ([]byte, error)
}
type Pending struct {
	Command     Command `json:"command"`
	Result      *Result `json:"result"`
	Disposition string  `json:"disposition,omitempty"`
}

func newStorage(dir string) Storage { return Storage{dir, protect, unprotect} }
func (s Storage) save(name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return errors.New("state encoding failed")
	}
	data, err = s.Seal(data)
	if err != nil {
		return errors.New("OS credential protection unavailable")
	}
	if err = os.MkdirAll(s.Dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(s.Dir, ".state-*")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return replaceFile(tmp, filepath.Join(s.Dir, name))
}
func (s Storage) load(name string, value any) error {
	info, err := os.Stat(filepath.Join(s.Dir, name))
	if err != nil {
		return err
	}
	if info.Size() > 1024*1024 {
		return errors.New("saved state exceeds limit")
	}
	data, err := os.ReadFile(filepath.Join(s.Dir, name))
	if err != nil {
		return err
	}
	data, err = s.Open(data)
	if err != nil {
		return errors.New("cannot decrypt saved state; use the original Windows account")
	}
	if json.Unmarshal(data, value) != nil {
		return errors.New("saved state is invalid; retained for review")
	}
	return nil
}
func (s Storage) archive(p Pending, disposition string) error {
	files, err := filepath.Glob(filepath.Join(s.Dir, "receipt-*.bin"))
	if err != nil {
		return err
	}
	if len(files) >= 100 {
		return errors.New("100 local receipts retained; review before continuing")
	}
	if !uuidPattern.MatchString(p.Command.ID) {
		return errors.New("invalid saved command identity")
	}
	p.Disposition = disposition
	if err = s.save("receipt-"+p.Command.ID+".bin", p); err != nil {
		return err
	}
	return os.Remove(filepath.Join(s.Dir, "pending.bin"))
}
