package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/MateusMontan/burnbox/internal/client"
	"github.com/MateusMontan/burnbox/internal/seal"
)

const (
	defaultIdentityFile = "burnbox-identity.key"
	maxKeyFile          = 8192
)

// keygen cria a identidade (chave privada cifrada com senha) e a chave pública.
func (a *app) keygen(args []string) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	out := fs.String("out", defaultIdentityFile, "")
	pwEnv := fs.String("identity-password-env", "", "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(a.stderr, "keygen não recebe argumentos; veja 'burnbox help'")
		return 2
	}
	password, err := a.password(*pwEnv == "", *pwEnv, true)
	if err != nil {
		return a.fail("%v", err)
	}
	defer clear(password)

	id, err := seal.GenerateIdentity()
	if err != nil {
		return a.fail("falha ao gerar as chaves")
	}
	file, err := id.Export(password)
	if errors.Is(err, seal.ErrWeakPassword) {
		return a.fail("a senha da identidade precisa de pelo menos %d caracteres", seal.MinIdentityPassword)
	}
	if err != nil {
		return a.fail("falha ao proteger a identidade")
	}
	pk := id.PublicKey()
	// Nunca sobrescrever: perder uma identidade é perder o que foi enviado a ela.
	if err := writeNew(*out, file+"\n", 0o600); err != nil {
		return a.fail("%v", err)
	}
	if err := writeNew(*out+".pub", pk.String()+"\n", 0o644); err != nil {
		return a.fail("%v", err)
	}
	fmt.Fprintf(a.stderr, "Identidade (NÃO compartilhe): %s\nChave pública (envie a quem vai mandar segredos): %s.pub\nCódigo de conferência: %s\n",
		*out, *out, pk.Fingerprint())
	return 0
}

func writeNew(path, content string, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) // #nosec G304 -- o caminho é escolhido pelo próprio usuário (--out)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("o arquivo %s já existe e não será sobrescrito", path)
	}
	if err != nil {
		return fmt.Errorf("não foi possível criar %s", path)
	}
	_, werr := f.WriteString(content)
	if cerr := f.Close(); werr != nil || cerr != nil {
		return fmt.Errorf("falha ao gravar %s", path)
	}
	return nil
}

func readKeyFile(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- o caminho é escolhido pelo próprio usuário
	if err != nil {
		return "", fmt.Errorf("não foi possível abrir %s", path)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile))
	if err != nil {
		return "", fmt.Errorf("falha ao ler %s", path)
	}
	return string(b), nil
}

// loadPublicKey aceita a própria chave ou o caminho de um arquivo .pub.
func loadPublicKey(value string) (seal.PublicKey, error) {
	if !strings.HasPrefix(value, "burnbox-pk1:") {
		content, err := readKeyFile(value)
		if err != nil {
			return seal.PublicKey{}, err
		}
		value = content
	}
	pk, err := seal.ParsePublicKey(value)
	if err != nil {
		return seal.PublicKey{}, errors.New("chave pública inválida")
	}
	return pk, nil
}

// readRecipient abre a identidade e confere que é a certa ANTES de consumir.
func (a *app) readRecipient(ctx context.Context, cl *client.Client, id, keyID, path, pwEnv, out string, force bool) int {
	if path == "" {
		return a.fail("este segredo foi cifrado para uma chave pública; use --identity ARQUIVO (nenhuma leitura foi gasta)")
	}
	content, err := readKeyFile(path)
	if err != nil {
		return a.fail("%v", err)
	}
	password, err := a.password(pwEnv == "", pwEnv, false)
	if err != nil {
		return a.fail("%v (nenhuma leitura foi gasta)", err)
	}
	defer clear(password)
	identity, err := seal.ImportIdentity(content, password)
	if err != nil {
		return a.fail("não foi possível abrir a identidade: senha ou arquivo incorretos (nenhuma leitura foi gasta)")
	}
	if hex.EncodeToString(identity.PublicKey().KeyID()) != keyID {
		return a.fail("este segredo foi enviado para outra chave (nenhuma leitura foi gasta)")
	}

	payload, _, err := cl.Consume(ctx, id)
	if err != nil {
		if client.IsNotFound(err) {
			return a.fail("o segredo foi consumido por outra pessoa neste instante")
		}
		return a.fail("%v", err)
	}
	plain, err := seal.OpenWith(payload, identity)
	if err != nil {
		return a.fail("não foi possível decifrar o conteúdo. O segredo já foi consumido no servidor")
	}
	defer clear(plain)
	return a.output(plain, out, force)
}
