//go:build !windows

package main

import (
	"errors"
	"os"
	"syscall"
)

func protect([]byte) ([]byte, error)    { return nil, errors.New("Windows DPAPI required") }
func unprotect([]byte) ([]byte, error)  { return nil, errors.New("Windows DPAPI required") }
func replaceFile(old, new string) error { return os.Rename(old, new) }
func acquireLock(path string) (func(), error) {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, e
	}
	return func() { f.Close() }, nil
}
func hideProcess(*syscall.SysProcAttr) {}
func readSecret() (string, error)      { return "", errors.New("Windows required") }
