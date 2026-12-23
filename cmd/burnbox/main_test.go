package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MateusMontan/burnbox/internal/api"
	"github.com/MateusMontan/burnbox/internal/config"
	"github.com/MateusMontan/burnbox/internal/format"
	"github.com/MateusMontan/burnbox/internal/store"
)

// env de teste: servidor real (API + SQLite) em localhost, e a CLI chamada como
// função. Grava tudo o que o servidor recebeu, para provar o zero-knowledge.
type env struct {
	t      *testing.T
	server *httptest.Server

	mu       sync.Mutex
	received []string // métodos + URLs + corpos vistos pelo servidor
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvTTL(t, 7*24*time.Hour)
}

// newEnvTTL é newEnv com outro BURNBOX_MAX_TTL.
func newEnvTTL(t *testing.T, maxTTL time.Duration) *env {
	t.Helper()
	e := &env{t: t}
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "e2e.db"), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg := config.Config{MaxPayload: format.MaxPayload, MaxTTL: maxTTL}
	h := api.New(api.Options{Store: st, Config: cfg})

	e.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		e.mu.Lock()
		e.received = append(e.received, r.Method+" "+r.URL.String()+" "+r.Header.Get("Referer")+" "+string(body))
		e.mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(body))
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(e.server.Close)
	return e
}

type result struct {
	code        int
	out, errOut string
}

type opts struct {
	stdin  string
	env    map[string]string
	prompt func(string) ([]byte, error)
}

func (e *env) run(o opts, args ...string) result {
	e.t.Helper()
	var out, errOut bytes.Buffer
	a := &app{
		stdin: strings.NewReader(o.stdin), stdout: &out, stderr: &errOut,
		getenv: func(k string) string { return o.env[k] },
		prompt: o.prompt,
	}
	if a.prompt == nil {
		a.prompt = func(string) ([]byte, error) { return nil, errors.New("sem terminal") }
	}
	code := a.run(context.Background(), args)
	return result{code, out.String(), errOut.String()}
}

func (e *env) create(o opts, extra ...string) result {
	e.t.Helper()
	return e.run(o, append([]string{"create", "--server", e.server.URL}, extra...)...)
}

func promptSeq(answers ...string) func(string) ([]byte, error) {
	i := 0
	return func(string) ([]byte, error) {
		if i >= len(answers) {
			return nil, errors.New("sem mais respostas")
		}
		i++
		return []byte(answers[i-1]), nil
	}
}

func TestCreateReadOnce(t *testing.T) {
	e := newEnv(t)
	const secret = "token-super-secreto-ABC123"

	c := e.create(opts{stdin: secret})
	if c.code != 0 {
		t.Fatalf("create: %d %s", c.code, c.errOut)
	}
	lnk := strings.TrimSpace(c.out)

	r := e.run(opts{}, "read", lnk)
	if r.code != 0 || r.out != secret {
		t.Fatalf("read: code=%d out=%q err=%s", r.code, r.out, r.errOut)
	}

	// Segunda leitura: falha, e a mensagem não repete o link nem a chave.
	r2 := e.run(opts{}, "read", lnk)
	if r2.code == 0 || !strings.Contains(r2.errOut, "já consumido") {
		t.Fatalf("segunda leitura deveria falhar: %d %s", r2.code, r2.errOut)
	}
	key := lnk[strings.Index(lnk, "#")+1:]
	if strings.Contains(r2.errOut, key) {
		t.Fatal("mensagem de erro vaza a chave")
	}
}

// A propriedade central do projeto: o servidor NUNCA recebe o texto claro nem a chave.
func TestServerNeverSeesPlaintextOrKey(t *testing.T) {
	e := newEnv(t)
	const secret = "TEXTO-CLARO-QUE-O-SERVIDOR-NAO-PODE-VER"
	c := e.create(opts{stdin: secret}, "--password-env", "PW")
	_ = c
	c = e.create(opts{stdin: secret, env: map[string]string{"PW": "SENHA-QUE-O-SERVIDOR-NAO-PODE-VER"}}, "--password-env", "PW")
	if c.code != 0 {
		t.Fatalf("create: %s", c.errOut)
	}
	lnk := strings.TrimSpace(c.out)
	key := lnk[strings.Index(lnk, "#")+1:]
	id := lnk[strings.LastIndex(lnk, "/")+1 : strings.Index(lnk, "#")]

	r := e.run(opts{env: map[string]string{"PW": "SENHA-QUE-O-SERVIDOR-NAO-PODE-VER"}}, "read", "--password-env", "PW", lnk)
	if r.code != 0 || r.out != secret {
		t.Fatalf("read: %d %q %s", r.code, r.out, r.errOut)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.received) < 3 {
		t.Fatalf("o servidor deveria ter visto requisições, viu %d", len(e.received))
	}
	for _, req := range e.received {
		for name, s := range map[string]string{"texto claro": secret, "senha": "SENHA-QUE-O-SERVIDOR-NAO-PODE-VER", "chave": key} {
			if strings.Contains(req, s) {
				t.Errorf("o servidor recebeu o(a) %s em: %.80s", name, req)
			}
		}
	}
	if !strings.Contains(strings.Join(e.received, "\n"), id) {
		t.Error("sanidade: o id deveria aparecer no caminho")
	}
}

func TestPasswordViaEnv(t *testing.T) {
	e := newEnv(t)
	good := map[string]string{"PW": "correct horse"}
	c := e.create(opts{stdin: "dados", env: good}, "--password-env", "PW")
	if c.code != 0 || !strings.Contains(c.errOut, "OUTRO canal") {
		t.Fatalf("create: %d %s", c.code, c.errOut)
	}
	lnk := strings.TrimSpace(c.out)

	// Sem senha e sem terminal: erro, e NENHUMA leitura é gasta.
	r := e.run(opts{}, "read", lnk)
	if r.code == 0 || !strings.Contains(r.errOut, "nenhuma leitura foi gasta") {
		t.Fatalf("deveria falhar sem gastar leitura: %d %s", r.code, r.errOut)
	}
	// Ainda dá para ler com a senha certa.
	r = e.run(opts{env: good}, "read", "--password-env", "PW", lnk)
	if r.code != 0 || r.out != "dados" {
		t.Fatalf("read com senha: %d %q %s", r.code, r.out, r.errOut)
	}
}

func TestWrongPasswordFromEnvConsumesAndSaysSo(t *testing.T) {
	e := newEnv(t)
	c := e.create(opts{stdin: "dados", env: map[string]string{"PW": "certa"}}, "--password-env", "PW")
	lnk := strings.TrimSpace(c.out)
	r := e.run(opts{env: map[string]string{"PW": "errada"}}, "read", "--password-env", "PW", lnk)
	if r.code == 0 || !strings.Contains(r.errOut, "já foi consumido") {
		t.Fatalf("%d %s", r.code, r.errOut)
	}
}

func TestPasswordPromptFlow(t *testing.T) {
	e := newEnv(t)
	c := e.create(opts{stdin: "dados", prompt: promptSeq("minha senha", "minha senha")}, "--password-prompt")
	if c.code != 0 {
		t.Fatalf("create: %s", c.errOut)
	}
	lnk := strings.TrimSpace(c.out)

	// Leitura pede a senha automaticamente; a primeira tentativa está errada e a segunda acerta,
	// sem gastar uma segunda leitura no servidor.
	r := e.run(opts{prompt: promptSeq("errada", "minha senha")}, "read", lnk)
	if r.code != 0 || r.out != "dados" {
		t.Fatalf("read: %d %q %s", r.code, r.out, r.errOut)
	}
}

func TestCreatePromptMismatch(t *testing.T) {
	e := newEnv(t)
	c := e.create(opts{stdin: "x", prompt: promptSeq("a", "b")}, "--password-prompt")
	if c.code == 0 || !strings.Contains(c.errOut, "não conferem") {
		t.Fatalf("%d %s", c.code, c.errOut)
	}
}

func TestFileInputOutputAndTrim(t *testing.T) {
	e := newEnv(t)
	dir := t.TempDir()
	in := filepath.Join(dir, "in.txt")
	if err := os.WriteFile(in, []byte("conteudo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := e.create(opts{}, "--file", in, "--trim")
	if c.code != 0 {
		t.Fatalf("create: %s", c.errOut)
	}
	out := filepath.Join(dir, "out.txt")
	r := e.run(opts{}, "read", "--out", out, strings.TrimSpace(c.out))
	if r.code != 0 {
		t.Fatalf("read: %s", r.errOut)
	}
	got, _ := os.ReadFile(out)
	if string(got) != "conteudo" {
		t.Fatalf("arquivo = %q", got)
	}
	if r.out != "" {
		t.Fatal("com --out nada deveria ir para stdout")
	}

	// Não sobrescreve sem --force.
	c2 := e.create(opts{stdin: "outro"})
	r2 := e.run(opts{}, "read", "--out", out, strings.TrimSpace(c2.out))
	if r2.code == 0 || !strings.Contains(r2.errOut, "--force") {
		t.Fatalf("deveria recusar sobrescrever: %d %s", r2.code, r2.errOut)
	}
	if got, _ := os.ReadFile(out); string(got) != "conteudo" {
		t.Fatal("o arquivo foi sobrescrito sem --force")
	}
}

func TestReadLinkFromStdin(t *testing.T) {
	e := newEnv(t)
	c := e.create(opts{stdin: "via stdin"})
	r := e.run(opts{stdin: c.out}, "read", "-")
	if r.code != 0 || r.out != "via stdin" {
		t.Fatalf("%d %q %s", r.code, r.out, r.errOut)
	}
}

func TestMultipleViews(t *testing.T) {
	e := newEnv(t)
	c := e.create(opts{stdin: "dois"}, "--views", "2")
	lnk := strings.TrimSpace(c.out)
	for i := range 2 {
		if r := e.run(opts{}, "read", lnk); r.code != 0 || r.out != "dois" {
			t.Fatalf("leitura %d: %d %s", i+1, r.code, r.errOut)
		}
	}
	if r := e.run(opts{}, "read", lnk); r.code == 0 {
		t.Fatal("terceira leitura deveria falhar")
	}
}

func TestWrongKeyInLink(t *testing.T) {
	e := newEnv(t)
	c := e.create(opts{stdin: "dados"})
	lnk := strings.TrimSpace(c.out)
	// Troca o primeiro caractere da chave: no último, parte dos bits é ignorada
	// pelo base64 e a "chave errada" podia ser igual à certa.
	i := strings.IndexByte(lnk, '#') + 1
	bad := lnk[:i] + map[bool]string{true: "B", false: "A"}[lnk[i] == 'A'] + lnk[i+1:]
	r := e.run(opts{}, "read", bad)
	if r.code == 0 || !strings.Contains(r.errOut, "decifrar") {
		t.Fatalf("%d %s", r.code, r.errOut)
	}
}

func TestInputValidation(t *testing.T) {
	e := newEnv(t)
	cases := map[string][]string{
		"sem comando":            {},
		"comando desconhecido":   {"explodir"},
		"read sem link":          {"read"},
		"link inválido":          {"read", "https://x.example/s/curto#abc"},
		"http fora de localhost": {"create", "--server", "http://example.com"},
		"create sem servidor":    {"create"},
	}
	for name, args := range cases {
		if r := e.run(opts{stdin: "x"}, args...); r.code == 0 {
			t.Errorf("%s: deveria falhar", name)
		}
	}
	if r := e.create(opts{stdin: ""}); r.code == 0 {
		t.Error("segredo vazio deveria falhar")
	}
	if r := e.create(opts{stdin: strings.Repeat("x", format.MaxPlaintext+1)}); r.code == 0 || !strings.Contains(r.errOut, "grande demais") {
		t.Errorf("segredo grande: %d %s", r.code, r.errOut)
	}
	if r := e.create(opts{stdin: "x", env: map[string]string{}}, "--password-env", "NAO_EXISTE"); r.code == 0 {
		t.Error("variável de senha vazia deveria falhar")
	}
	if r := e.create(opts{stdin: "x"}, "--password-prompt", "--password-env", "PW"); r.code == 0 {
		t.Error("prompt e env juntos deveriam falhar")
	}
}

func TestCreateWithAPIToken(t *testing.T) {
	st, _ := store.OpenSQLite(filepath.Join(t.TempDir(), "t.db"), 0)
	defer st.Close()
	cfg := config.Config{MaxPayload: format.MaxPayload, MaxTTL: 7 * 24 * time.Hour, APIToken: "token-longo-de-teste-123"}
	srv := httptest.NewServer(api.New(api.Options{Store: st, Config: cfg}))
	defer srv.Close()

	run := func(token string) result {
		var out, errOut bytes.Buffer
		a := &app{stdin: strings.NewReader("x"), stdout: &out, stderr: &errOut,
			getenv: func(k string) string {
				if k == "BURNBOX_API_TOKEN" {
					return token
				}
				return ""
			}}
		code := a.run(context.Background(), []string{"create", "--server", srv.URL})
		return result{code, out.String(), errOut.String()}
	}
	if r := run(""); r.code == 0 {
		t.Error("sem token deveria falhar")
	}
	if r := run("token-longo-de-teste-123"); r.code != 0 {
		t.Errorf("com token: %s", r.errOut)
	}
}

func TestDoesNotFollowRedirects(t *testing.T) {
	var hit bool
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer evil.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()

	var out, errOut bytes.Buffer
	a := &app{stdin: strings.NewReader("x"), stdout: &out, stderr: &errOut, getenv: func(string) string { return "" }}
	if code := a.run(context.Background(), []string{"create", "--server", redir.URL}); code == 0 {
		t.Fatal("deveria falhar")
	}
	if hit {
		t.Fatal("o cliente seguiu o redirecionamento")
	}
}

func TestVersionAndHelp(t *testing.T) {
	e := newEnv(t)
	if r := e.run(opts{}, "version"); r.code != 0 || !strings.Contains(r.out, "burnbox") {
		t.Errorf("version: %+v", r)
	}
	if r := e.run(opts{}, "help"); r.code != 0 || !strings.Contains(r.out, "burnbox read") {
		t.Errorf("help: %+v", r)
	}
}
