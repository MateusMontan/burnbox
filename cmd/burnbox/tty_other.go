//go:build !windows

package main

import "os"

// openTTY abre o terminal de controle, mesmo que stdin esteja redirecionado.
func openTTY() (*os.File, error) { return os.OpenFile("/dev/tty", os.O_RDWR, 0) }
