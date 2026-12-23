// Comando burnbox: cria e lê segredos de uso único. Toda a criptografia
// acontece aqui, no cliente; o servidor só vê texto cifrado.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/MateusMontan/burnbox/internal/client"
	"github.com/MateusMontan/burnbox/internal/format"
	"github.com/MateusMontan/burnbox/internal/link"
	"github.com/MateusMontan/burnbox/internal/seal"
)

var version = "dev"

const usageText = `burnbox: compartilhe segredos de uso único, cifrados no seu computador.

Uso:
  burnbox create [opções]        cifra o segredo (lido de stdin ou --file) e imprime o link
  burnbox read [opções] <link>   lê o segredo UMA vez (use "-" para ler o link de stdin)
  burnbox keygen [--out ARQ]     cria a sua identidade para receber segredos (pós-quântico)
  burnbox send --to CHAVE [...]  cifra para a chave pública de alguém; o link não tem chave
  burnbox version

Opções de create:
  --server URL          servidor (ou BURNBOX_SERVER). Token de criação: BURNBOX_API_TOKEN
  --ttl 7d              validade: 30m, 24h, 7d... Sem a opção vale o padrão do
                        servidor (24h, ou o máximo dele, se for menor)
  --views 1             número de leituras permitidas (1 a 10)
  --file CAMINHO        lê o segredo de um arquivo em vez de stdin
  --trim                remove UMA quebra de linha final (útil com echo)
  --correlation-id ID   rótulo que volta nos webhooks; o servidor o VÊ: nada sensível
  --password-prompt     pede uma senha extra (segundo fator, envie por outro canal)
  --password-env NOME   usa a senha da variável de ambiente NOME

Opções de read (coloque ANTES do link):
  --password-prompt, --password-env NOME   como acima
  --out CAMINHO         grava em arquivo (permissão 0600) em vez de stdout
  --force               permite sobrescrever --out

Modo destinatário:
  keygen --out ARQ                identidade (padrão: burnbox-identity.key) e ARQ.pub
  send --to ARQ.pub|burnbox-pk1:...   aceita as opções de create, menos senha
  read --identity ARQ <link>      decifra com a sua identidade
  --identity-password-env NOME    senha da identidade por variável (keygen e read)

Dica: o link contém a chave. Para não deixá-lo no histórico do shell, use
  burnbox read -     e cole o link (ou passe por stdin).
`

type app struct {
	stdin      io.Reader
	stdout     io.Writer
	stderr     io.Writer
	getenv     func(string) string
	prompt     func(msg string) ([]byte, error)
	httpClient *http.Client // nil = padrão
	stdoutTTY  bool         // stdout é um terminal: aplicar displaySafe
}

func main() {
	a := &app{
		stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, getenv: os.Getenv, prompt: promptPassword,
		stdoutTTY: term.IsTerminal(int(os.Stdout.Fd())),
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(a.run(ctx, os.Args[1:]))
}

func (a *app) run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.stderr, usageText)
		return 2
	}
	switch args[0] {
	case "create":
		return a.create(ctx, args[1:], false)
	case "send":
		return a.create(ctx, args[1:], true)
	case "keygen":
		return a.keygen(args[1:])
	case "read":
		return a.read(ctx, args[1:])
	case "version", "--version":
		fmt.Fprintln(a.stdout, "burnbox", version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(a.stdout, usageText)
		return 0
	}
	fmt.Fprintf(a.stderr, "comando desconhecido: %q\n\n%s", args[0], usageText)
	return 2
}

func (a *app) fail(format string, v ...any) int {
	fmt.Fprintf(a.stderr, "erro: "+format+"\n", v...)
	return 1
}

// ---------------------------------------------------------------- create

func (a *app) create(ctx context.Context, args []string, toRecipient bool) int {
	name := "create"
	if toRecipient {
		name = "send"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	serverFlag := fs.String("server", a.getenv("BURNBOX_SERVER"), "")
	var ttl ttlFlag
	fs.Var(&ttl, "ttl", "")
	views := fs.Int("views", 1, "")
	file := fs.String("file", "", "")
	trim := fs.Bool("trim", false, "")
	correlation := fs.String("correlation-id", "", "")
	pwPrompt := fs.Bool("password-prompt", false, "")
	pwEnv := fs.String("password-env", "", "")
	to := new(string)
	if toRecipient {
		to = fs.String("to", "", "")
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(a.stderr, "%s não recebe argumentos; veja 'burnbox help'\n", name)
		return 2
	}
	// Zero significa "não informado" para o cliente: um --ttl 0 explícito não
	// pode virar o padrão do servidor em silêncio.
	if ttl.set && ttl.d == 0 {
		return a.fail("--ttl deve ser maior que zero")
	}
	var recipient seal.PublicKey
	if toRecipient {
		if *to == "" {
			return a.fail("informe a chave do destinatário com --to")
		}
		if *pwPrompt || *pwEnv != "" {
			return a.fail("send não usa senha: só a identidade do destinatário abre o segredo")
		}
		var err error
		if recipient, err = loadPublicKey(*to); err != nil {
			return a.fail("%v", err)
		}
	}
	if *serverFlag == "" {
		return a.fail("informe o servidor com --server ou BURNBOX_SERVER")
	}
	server, err := url.Parse(*serverFlag)
	if err != nil {
		return a.fail("servidor inválido")
	}
	cl, err := client.New(server, a.getenv("BURNBOX_API_TOKEN"), a.httpClient)
	if err != nil {
		return a.fail("%v", err)
	}

	plain, err := a.readSecret(*file)
	if err != nil {
		return a.fail("%v", err)
	}
	defer clear(plain)
	if *trim {
		plain = bytes.TrimSuffix(bytes.TrimSuffix(plain, []byte("\n")), []byte("\r"))
	}
	if len(plain) == 0 {
		return a.fail("o segredo está vazio")
	}

	password, err := a.password(*pwPrompt, *pwEnv, true)
	if err != nil {
		return a.fail("%v", err)
	}
	defer clear(password)

	var payload, key []byte
	limit := format.MaxPlaintext
	if toRecipient {
		limit = format.MaxRecipientPlaintext
		payload, err = seal.SealTo(plain, recipient)
	} else {
		payload, key, err = seal.Seal(plain, password)
	}
	if err != nil {
		if errors.Is(err, seal.ErrPlaintextTooLarge) {
			return a.fail("segredo grande demais (máximo %d bytes)", limit)
		}
		return a.fail("falha ao cifrar")
	}
	defer clear(key)

	res, err := cl.Create(ctx, client.CreateParams{Payload: payload, TTL: ttl.d, MaxViews: *views, CorrelationID: *correlation})
	if err != nil {
		return a.fail("%v", err)
	}
	var out string
	if toRecipient {
		out, err = link.BuildRecipient(server, res.ID)
	} else {
		out, err = link.Build(server, res.ID, key)
	}
	if err != nil {
		return a.fail("não foi possível montar o link")
	}
	fmt.Fprintln(a.stdout, out)
	fmt.Fprintf(a.stderr, "Expira em %s (UTC) · leituras permitidas: %d\n", res.ExpiresAt.UTC().Format("2006-01-02 15:04"), *views)
	if res.Ref != "" {
		fmt.Fprintf(a.stderr, "Ref (para a auditoria): %s\n", res.Ref)
	}
	if toRecipient {
		fmt.Fprintf(a.stderr, "Cifrado para a chave %s. Confira esse código com o destinatário.\n", recipient.Fingerprint())
	}
	if len(password) > 0 {
		fmt.Fprintln(a.stderr, "Este segredo exige senha: envie a senha por OUTRO canal.")
	}
	return 0
}

// ttlFlag é o --ttl: o formato de time.ParseDuration, ou um número inteiro de
// dias com o sufixo d.
type ttlFlag struct {
	d   time.Duration
	set bool
}

func (f *ttlFlag) String() string { return "" }

func (f *ttlFlag) Set(s string) error {
	var d time.Duration
	if days, ok := strings.CutSuffix(s, "d"); ok {
		const day = 24 * time.Hour
		n, err := strconv.ParseUint(days, 10, 63)
		if err != nil || n > uint64(math.MaxInt64/day) {
			return errors.New("número de dias inválido")
		}
		d = time.Duration(n) * day
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return errors.New("use algo como 30m, 24h ou 7d")
		}
	}
	f.d, f.set = d, true
	return nil
}

// readSecret lê o segredo de --file ou de stdin (recusa terminal interativo,
// para não ecoar o segredo na tela nem prendê-lo no histórico).
func (a *app) readSecret(file string) ([]byte, error) {
	limit := int64(format.MaxPlaintext) + 1
	if file != "" {
		f, err := os.Open(file) // #nosec G304 -- o caminho é escolhido pelo próprio usuário na linha de comando
		if err != nil {
			return nil, errors.New("não foi possível abrir o arquivo")
		}
		defer f.Close()
		return readLimited(f, limit)
	}
	if f, ok := a.stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		return nil, errors.New("envie o segredo por stdin (ex.: type segredo.txt | burnbox create) ou use --file")
	}
	return readLimited(a.stdin, limit)
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		return nil, errors.New("falha ao ler o segredo")
	}
	if int64(len(b)) >= limit {
		return nil, fmt.Errorf("segredo grande demais (máximo %d bytes)", format.MaxPlaintext)
	}
	return b, nil
}

// password obtém a senha por prompt ou por variável de ambiente. Devolve nil se
// nenhuma das duas foi pedida. Senha NUNCA vem de flag (apareceria na lista de
// processos e no histórico).
func (a *app) password(prompt bool, envName string, confirm bool) ([]byte, error) {
	if prompt && envName != "" {
		return nil, errors.New("use só um entre --password-prompt e --password-env")
	}
	if envName != "" {
		v := a.getenv(envName)
		if v == "" {
			return nil, fmt.Errorf("a variável %s está vazia ou não definida", envName)
		}
		return []byte(v), nil
	}
	if !prompt {
		return nil, nil
	}
	pw, err := a.prompt("Senha: ")
	if err != nil {
		return nil, err
	}
	if len(pw) == 0 {
		return nil, errors.New("senha vazia")
	}
	if confirm {
		again, err := a.prompt("Repita a senha: ")
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(pw, again) {
			return nil, errors.New("as senhas não conferem")
		}
		clear(again)
	}
	return pw, nil
}

// ---------------------------------------------------------------- read

func (a *app) read(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("read", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	pwPrompt := fs.Bool("password-prompt", false, "")
	pwEnv := fs.String("password-env", "", "")
	outPath := fs.String("out", "", "")
	force := fs.Bool("force", false, "")
	identityPath := fs.String("identity", "", "")
	identityEnv := fs.String("identity-password-env", "", "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(a.stderr, "uso: burnbox read [opções] <link>   (coloque as opções antes do link)")
		return 2
	}

	raw := fs.Arg(0)
	if raw == "-" {
		b, err := readLimited(a.stdin, 4096)
		if err != nil {
			return a.fail("%v", err)
		}
		raw = string(b)
	}
	lk, err := link.ParseAny(raw)
	if err != nil {
		return a.fail("link inválido (confira se ele está inteiro, incluindo o # e o que vem depois)")
	}
	defer clear(lk.Key)

	cl, err := client.New(lk.Server, "", a.httpClient)
	if err != nil {
		return a.fail("%v", err)
	}

	// 1. Consulta SEM consumir: descobre se há senha antes de gastar a leitura.
	meta, err := cl.Meta(ctx, lk.ID)
	if err != nil {
		if client.IsNotFound(err) {
			return a.fail("segredo inexistente, expirado ou já consumido (se você não o abriu antes, alguém pode ter aberto o link)")
		}
		return a.fail("%v", err)
	}

	if meta.RecipientKeyID != "" {
		return a.readRecipient(ctx, cl, lk.ID, meta.RecipientKeyID, *identityPath, *identityEnv, *outPath, *force)
	}
	if lk.Key == nil {
		return a.fail("link inválido: falta o # e a chave que vem depois (nenhuma leitura foi gasta)")
	}

	// 2. Obtém a senha, se for preciso, ANTES de consumir.
	password, err := a.password(*pwPrompt, *pwEnv, false)
	if err != nil {
		return a.fail("%v", err)
	}
	if meta.PasswordRequired && len(password) == 0 {
		password, err = a.prompt("Este segredo exige senha: ")
		if err != nil || len(password) == 0 {
			return a.fail("este segredo exige senha; use --password-prompt ou --password-env (nenhuma leitura foi gasta)")
		}
	}
	defer func() { clear(password) }() // closure: a variável pode ser trocada na repetição da senha

	// 3. Consome (agora sim, uma única vez) e decifra localmente.
	payload, _, err := cl.Consume(ctx, lk.ID)
	if err != nil {
		if client.IsNotFound(err) {
			return a.fail("o segredo foi consumido por outra pessoa neste instante")
		}
		return a.fail("%v", err)
	}

	plain, err := seal.Open(payload, lk.Key, password)
	// Um servidor desonesto poderia ter dito "sem senha" na consulta. Com o
	// payload já em memória, ainda dá para pedir a senha sem gastar outra leitura.
	if errors.Is(err, seal.ErrPasswordRequired) {
		if pw, perr := a.prompt("Este segredo exige senha: "); perr == nil && len(pw) > 0 {
			password = pw
			plain, err = seal.Open(payload, lk.Key, password)
		}
	}
	// Com o payload já em memória, uma senha errada digitada no prompt pode ser
	// repetida sem gastar outra leitura.
	for attempt := 0; errors.Is(err, seal.ErrDecrypt) && len(password) > 0 && *pwEnv == "" && attempt < 2; attempt++ {
		fmt.Fprintln(a.stderr, "Não foi possível decifrar (senha incorreta?). Tente de novo.")
		pw, perr := a.prompt("Senha: ")
		if perr != nil {
			break
		}
		clear(password)
		password = pw
		plain, err = seal.Open(payload, lk.Key, password)
	}
	if err != nil {
		return a.fail("não foi possível decifrar: a chave do link, a senha ou o conteúdo estão incorretos. O segredo já foi consumido no servidor")
	}
	defer clear(plain)

	return a.output(plain, *outPath, *force)
}

func (a *app) output(plain []byte, path string, force bool) int {
	if path != "" {
		flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
		if force {
			flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
		}
		f, err := os.OpenFile(path, flags, 0o600) // #nosec G304 -- o caminho é escolhido pelo próprio usuário (--out)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return a.fail("o arquivo já existe; use --force para sobrescrever (o segredo foi consumido e NÃO foi mostrado)")
			}
			return a.fail("não foi possível criar o arquivo (o segredo foi consumido e NÃO foi mostrado)")
		}
		if _, err := f.Write(plain); err != nil {
			_ = f.Close()
			return a.fail("falha ao gravar o arquivo")
		}
		if err := f.Close(); err != nil {
			return a.fail("falha ao gravar o arquivo")
		}
		fmt.Fprintf(a.stderr, "Segredo gravado em %s\n", path)
		return 0
	}
	if a.stdoutTTY {
		safe, changed := displaySafe(plain)
		if _, err := a.stdout.Write(safe); err != nil {
			return a.fail("falha ao escrever na saída")
		}
		fmt.Fprintln(a.stdout)
		if changed {
			fmt.Fprintln(a.stderr, "Aviso: o segredo continha caracteres de controle, mostrados escapados (\\xNN, \\u{NNNN}). Para os bytes exatos use --out.")
		}
		return 0
	}
	// Redirecionado para arquivo ou pipe: os bytes saem exatamente como são.
	if _, err := a.stdout.Write(plain); err != nil {
		return a.fail("falha ao escrever na saída")
	}
	return 0
}

// promptPassword lê uma senha SEM eco, direto do terminal (mesmo com stdin
// redirecionado).
func promptPassword(msg string) ([]byte, error) {
	tty, err := openTTY()
	if err != nil {
		return nil, errors.New("não há terminal interativo; use --password-env")
	}
	defer tty.Close()
	fmt.Fprint(os.Stderr, msg)
	pw, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, errors.New("falha ao ler a senha")
	}
	return pw, nil
}
