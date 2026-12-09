//go:build !windows

package server

import "fmt"

func ShowSaveExcelDialog(ownerHwnd uintptr, defaultName string) (string, bool, error) {
	return "", false, fmt.Errorf("native save dialog unsupported on this OS")
}

func ShowSaveFileDialog(ownerHwnd uintptr, title, defaultName, filterStr, defExt string) (string, bool, error) {
	return "", false, fmt.Errorf("native save dialog unsupported on this OS")
}

func ShowOpenFileDialog(ownerHwnd uintptr, title, filterStr string) (string, bool, error) {
	return "", false, fmt.Errorf("native open dialog unsupported on this OS")
}

func OpenPathInOS(path string, revealInFolder bool) error {
	return nil
}
