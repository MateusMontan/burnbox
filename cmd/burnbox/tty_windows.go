//go:build windows

package main

import "os"

// openTTY abre o console de entrada, mesmo que stdin esteja redirecionado.
func openTTY() (*os.File, error) { return os.OpenFile("CONIN$", os.O_RDWR, 0) }
