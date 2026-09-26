//go:build windows

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

var crypt32 = syscall.NewLazyDLL("crypt32.dll")
var kernel32 = syscall.NewLazyDLL("kernel32.dll")

type blob struct {
	Size uint32
	Data *byte
}

func crypt(data []byte, decrypt bool) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty protected state")
	}
	in, out := blob{uint32(len(data)), &data[0]}, blob{}
	proc := crypt32.NewProc("CryptProtectData")
	if decrypt {
		proc = crypt32.NewProc("CryptUnprotectData")
	}
	ok, _, err := proc.Call(uintptr(unsafe.Pointer(&in)), 0, 0, 0, 0, 1, uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(data)
	if ok == 0 {
		return nil, err
	}
	defer kernel32.NewProc("LocalFree").Call(uintptr(unsafe.Pointer(out.Data)))
	result := append([]byte(nil), unsafe.Slice(out.Data, int(out.Size))...)
	return result, nil
}
func protect(data []byte) ([]byte, error)   { return crypt(data, false) }
func unprotect(data []byte) ([]byte, error) { return crypt(data, true) }
func replaceFile(old, new string) error {
	from, e := syscall.UTF16PtrFromString(old)
	if e != nil {
		return e
	}
	to, e := syscall.UTF16PtrFromString(new)
	if e != nil {
		return e
	}
	ok, _, err := kernel32.NewProc("MoveFileExW").Call(uintptr(unsafe.Pointer(from)), uintptr(unsafe.Pointer(to)), 0x1|0x8)
	if ok == 0 {
		return err
	}
	return nil
}
func acquireLock(path string) (func(), error) {
	p, e := syscall.UTF16PtrFromString(path)
	if e != nil {
		return nil, e
	}
	h, e := syscall.CreateFile(p, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if e != nil {
		return nil, errors.New("another Agent is using this data directory")
	}
	return func() { syscall.CloseHandle(h) }, nil
}
func hideProcess(cmd *syscall.SysProcAttr) { cmd.HideWindow = true; cmd.CreationFlags = 0x08000000 }
func readSecret() (string, error) {
	handle := syscall.Handle(os.Stdin.Fd())
	var mode uint32
	if syscall.GetConsoleMode(handle, &mode) == nil {
		set := kernel32.NewProc("SetConsoleMode")
		ok, _, err := set.Call(uintptr(handle), uintptr(mode&^0x4))
		if ok == 0 {
			return "", err
		}
		defer set.Call(uintptr(handle), uintptr(mode))
		defer fmt.Println()
	}
	input, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(input), err
}
