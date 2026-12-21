package desktop

import (
	"os"

	"golang.org/x/sys/windows"
)

func launch(verb, target string) error {
	action, err := windows.UTF16PtrFromString(verb)
	if err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, action, path, nil, nil, windows.SW_SHOWNORMAL)
}

func OpenBrowser(uri string) error { return launch("open", uri) }

func RelaunchElevated() error {
	path, err := os.Executable()
	if err != nil {
		return err
	}
	return launch("runas", path)
}
