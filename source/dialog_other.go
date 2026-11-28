//go:build !windows

package main

import "fmt"

func selectFolder(title, initial string) (string, error) {
	return "", fmt.Errorf("folder picker is available only in the Windows build")
}

func selectFile(title, initial, filter string) (string, error) {
	return "", fmt.Errorf("file picker is available only in the Windows build")
}
