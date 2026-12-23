// Command buildweb gera os dois arquivos da página de leitura que não são
// versionados: o WebAssembly e o wasm_exec.js da mesma versão do Go.
//
//	go run ./tools/buildweb
//
// Rode antes de compilar o burnboxd; sem eles a página web fica desativada.
package main

import (
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const outDir = "internal/web/static"

func main() {
	log.SetFlags(0)
	// #nosec G204 -- comando e argumentos são constantes deste programa.
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w",
		"-o", filepath.Join(outDir, "burnbox.wasm"), "./cmd/burnbox-wasm")
	cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		log.Fatalf("compilar o wasm: %v", err)
	}

	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		log.Fatalf("go env GOROOT: %v", err)
	}
	glue, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(root)), "lib", "wasm", "wasm_exec.js"))
	if err != nil {
		log.Fatalf("ler wasm_exec.js: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "wasm_exec.js"), glue, 0o644); err != nil { // #nosec G306 G703 -- arquivo público; o conteúdo vem do GOROOT e o destino é fixo
		log.Fatalf("gravar wasm_exec.js: %v", err)
	}
	log.Printf("página web gerada em %s", outDir)
}
