//go:build !windows

package desktop

import "errors"

func OpenBrowser(string) error { return errors.New("requires Windows") }
func RelaunchElevated() error  { return errors.New("requires Windows") }
