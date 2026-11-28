//go:build windows

package main

import (
	"encoding/base64"
	"fmt"
	"os/exec"
	"strings"
	"unicode/utf16"
)

func psEncodedCommand(script string) string {
	// Windows PowerShell -EncodedCommand expects UTF-16LE.
	units := utf16.Encode([]rune(script))
	raw := make([]byte, 0, len(units)*2)
	for _, unit := range units {
		raw = append(raw, byte(unit), byte(unit>>8))
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func runDialogScript(script string) (string, error) {
	output, err := exec.Command("powershell.exe", "-NoProfile", "-STA", "-NonInteractive", "-EncodedCommand", psEncodedCommand(script)).Output()
	if err != nil {
		return "", fmt.Errorf("Windows file picker failed: %w", err)
	}
	selected := strings.TrimSpace(string(output))
	if selected == "" {
		return "", fmt.Errorf("selection cancelled")
	}
	return selected, nil
}

func selectFolder(title, initial string) (string, error) {
	title = strings.ReplaceAll(title, "'", "''")
	initial = strings.ReplaceAll(initial, "'", "''")
	script := `Add-Type -AssemblyName System.Windows.Forms; $d=New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description='` + title + `'; $d.ShowNewFolderButton=$false;`
	if initial != "" {
		script += `$d.SelectedPath='` + initial + `';`
	}
	script += `if($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK){[Console]::Out.Write($d.SelectedPath)}`
	return runDialogScript(script)
}

func selectFile(title, initial, filter string) (string, error) {
	title = strings.ReplaceAll(title, "'", "''")
	initial = strings.ReplaceAll(initial, "'", "''")
	filter = strings.ReplaceAll(filter, "'", "''")
	if filter == "" {
		filter = "All files (*.*)|*.*"
	}
	script := `Add-Type -AssemblyName System.Windows.Forms; $d=New-Object System.Windows.Forms.OpenFileDialog; $d.Title='` + title + `'; $d.Filter='` + filter + `'; $d.CheckFileExists=$true;`
	if initial != "" {
		script += `$d.InitialDirectory='` + initial + `';`
	}
	script += `if($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK){[Console]::Out.Write($d.FileName)}`
	return runDialogScript(script)
}
