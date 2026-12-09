//go:build !windows

package server

import "fmt"

func ShowSaveExcelDialog(ownerHwnd uintptr, defaultName string) (string, bool, error) {
	return "", false, fmt.Errorf("native save dialog unsupported on this OS")
}

func OpenPathInOS(path string, revealInFolder bool) error {
	return nil
}
