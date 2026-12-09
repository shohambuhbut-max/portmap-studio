//go:build windows

package server

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	modcomdlg32              = syscall.NewLazyDLL("comdlg32.dll")
	procGetSaveFileName      = modcomdlg32.NewProc("GetSaveFileNameW")
	procGetOpenFileName      = modcomdlg32.NewProc("GetOpenFileNameW")
	procCommDlgExtendedError = modcomdlg32.NewProc("CommDlgExtendedError")

	modole32           = syscall.NewLazyDLL("ole32.dll")
	procCoInitializeEx = modole32.NewProc("CoInitializeEx")
	procCoUninitialize = modole32.NewProc("CoUninitialize")

	moduser32               = syscall.NewLazyDLL("user32.dll")
	procGetForegroundWindow = moduser32.NewProc("GetForegroundWindow")
)

const coinitApartmentThreaded = 0x2

type openFileName struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        unsafe.Pointer
	dwReserved        uint32
	flagsEx           uint32
}

const (
	ofnOverwritePrompt = 0x00000002
	ofnPathMustExist   = 0x00000800
	ofnFileMustExist   = 0x00001000
	ofnNoChangeDir     = 0x00000008
	ofnExplorer        = 0x00080000
)

// ShowSaveExcelDialog displays a modal native Windows "Save As" dialog for .xlsx export.
func ShowSaveExcelDialog(ownerHwnd uintptr, defaultName string) (string, bool, error) {
	return ShowSaveFileDialog(
		ownerHwnd,
		"Export Advice Switch Port Map",
		defaultName,
		"Excel Workbook (*.xlsx)\x00*.xlsx\x00All Files (*.*)\x00*.*\x00\x00",
		"xlsx",
	)
}

// ShowSaveFileDialog displays a modal native Windows "Save As" dialog on a locked STA thread.
// Returns (path, cancelled, err). Only returns cancelled=true when CommDlgExtendedError() == 0.
func ShowSaveFileDialog(ownerHwnd uintptr, title, defaultName, filterStr, defExt string) (string, bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded)
	if hr == 0 || hr == 1 { // S_OK or S_FALSE
		defer procCoUninitialize.Call()
	}

	if ownerHwnd == 0 {
		fg, _, _ := procGetForegroundWindow.Call()
		ownerHwnd = fg
	}

	fileBuf := make([]uint16, 1024)
	defUTF16, _ := syscall.UTF16FromString(defaultName)
	copy(fileBuf, defUTF16)

	filterUTF16 := utf16WithNulls(filterStr)
	titleUTF16, _ := syscall.UTF16PtrFromString(title)
	defExtUTF16, _ := syscall.UTF16PtrFromString(defExt)

	ofn := openFileName{
		lStructSize: uint32(unsafe.Sizeof(openFileName{})),
		hwndOwner:   ownerHwnd,
		lpstrFilter: &filterUTF16[0],
		lpstrFile:   &fileBuf[0],
		nMaxFile:    uint32(len(fileBuf)),
		lpstrTitle:  titleUTF16,
		flags:       ofnOverwritePrompt | ofnPathMustExist | ofnNoChangeDir | ofnExplorer,
		lpstrDefExt: defExtUTF16,
	}

	ret, _, _ := procGetSaveFileName.Call(uintptr(unsafe.Pointer(&ofn)))
	if ret == 0 {
		errCode, _, _ := procCommDlgExtendedError.Call()
		if errCode == 0 {
			return "", true, nil
		}
		return "", false, fmt.Errorf("Windows Save As dialog failed (code 0x%X)", errCode)
	}
	return syscall.UTF16ToString(fileBuf), false, nil
}

// ShowOpenFileDialog displays a modal native Windows "Open File" dialog on a locked STA thread.
func ShowOpenFileDialog(ownerHwnd uintptr, title, filterStr string) (string, bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hr, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded)
	if hr == 0 || hr == 1 {
		defer procCoUninitialize.Call()
	}

	if ownerHwnd == 0 {
		fg, _, _ := procGetForegroundWindow.Call()
		ownerHwnd = fg
	}

	fileBuf := make([]uint16, 1024)
	filterUTF16 := utf16WithNulls(filterStr)
	titleUTF16, _ := syscall.UTF16PtrFromString(title)

	ofn := openFileName{
		lStructSize: uint32(unsafe.Sizeof(openFileName{})),
		hwndOwner:   ownerHwnd,
		lpstrFilter: &filterUTF16[0],
		lpstrFile:   &fileBuf[0],
		nMaxFile:    uint32(len(fileBuf)),
		lpstrTitle:  titleUTF16,
		flags:       ofnFileMustExist | ofnPathMustExist | ofnNoChangeDir | ofnExplorer,
	}

	ret, _, _ := procGetOpenFileName.Call(uintptr(unsafe.Pointer(&ofn)))
	if ret == 0 {
		errCode, _, _ := procCommDlgExtendedError.Call()
		if errCode == 0 {
			return "", true, nil
		}
		return "", false, fmt.Errorf("Windows Open dialog failed (code 0x%X)", errCode)
	}
	return syscall.UTF16ToString(fileBuf), false, nil
}

func utf16WithNulls(s string) []uint16 {
	res := make([]uint16, len(s))
	for i := 0; i < len(s); i++ {
		res[i] = uint16(s[i])
	}
	return res
}

// OpenPathInOS opens an exported Excel file in Excel or reveals it in Windows Explorer.
func OpenPathInOS(path string, revealInFolder bool) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	if revealInFolder {
		cmd := exec.Command("explorer.exe", "/select,"+abs)
		return cmd.Start()
	}
	cmd := exec.Command("cmd", "/c", "start", "", abs)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Start()
}
