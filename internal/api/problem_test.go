package api

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/MateusMontan/burnbox/internal/config"
	"github.com/MateusMontan/burnbox/internal/store"
)

// Os valores de "type" são contrato: clientes decidem o que fazer por eles.
// Renomear um quebra quem integra; acrescentar um pede entrada aqui, na
// documentação e um caso em TestEveryProblemSlugIsReachable.
var problemSlugs = map[string]int{
	"internal":               http.StatusInternalServerError,
	"invalid-correlation-id": http.StatusUnprocessableEntity,
	"invalid-max-views":      http.StatusUnprocessableEntity,
	"invalid-payload":        http.StatusBadRequest,
	"invalid-request":        http.StatusBadRequest,
	"invalid-ttl":            http.StatusUnprocessableEntity,
	"not-found":              http.StatusNotFound,
	"payload-too-large":      http.StatusRequestEntityTooLarge,
	"rate-limited":           http.StatusTooManyRequests,
	"storage-full":           http.StatusServiceUnavailable,
	"unauthorized":           http.StatusUnauthorized,
	"unhealthy":              http.StatusServiceUnavailable,
	"unsupported-media-type": http.StatusUnsupportedMediaType,
}

type brokenStore struct{ store.Store }

func (brokenStore) Ping(context.Context) error                 { return errors.New("fora do ar") }
func (brokenStore) Create(context.Context, store.Secret) error { return errors.New("fora do ar") }

func TestEveryProblemSlugIsReachable(t *testing.T) {
	seen := map[string]bool{}
	check := func(want string, w *httptest.ResponseRecorder) {
		t.Helper()
		var p problem
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
			t.Fatalf("%s: %v (%s)", want, err, w.Body)
		}
		status, known := problemSlugs[want]
		if !known || p.Type != "/problems/"+want || w.Code != status || p.Status != status {
			t.Errorf("%s: type=%q status=%d/%d, esperado %d", want, p.Type, w.Code, p.Status, status)
		}
		if ct := w.Header().Get("Content-Type"); ct != "application/problem+json" {
			t.Errorf("%s: Content-Type %q", want, ct)
		}
		seen[want] = true
	}
	body := createBody(validPayload(), "")

	hn := newHarness(t, nil)
	check("not-found", hn.do("GET", "/nada", ""))
	check("unsupported-media-type", hn.do("POST", "/v1/secrets", body, "Content-Type", "text/plain"))
	check("invalid-request", hn.do("POST", "/v1/secrets", "{"))
	check("invalid-payload", hn.do("POST", "/v1/secrets", createBody("AAAA", "")))
	check("invalid-ttl", hn.do("POST", "/v1/secrets", createBody(validPayload(), `"ttl_seconds":1`)))
	check("invalid-max-views", hn.do("POST", "/v1/secrets", createBody(validPayload(), `"max_views":11`)))
	check("invalid-correlation-id", hn.do("POST", "/v1/secrets", createBody(validPayload(), `"correlation_id":"a b"`)))
	check("payload-too-large", hn.do("POST", "/v1/secrets", createBody(strings.Repeat("A", 100_000), "")))

	auth := newHarness(t, func(c *config.Config) { c.APIToken = "token-longo-de-teste-123" })
	check("unauthorized", auth.do("POST", "/v1/secrets", body))

	full := newHarness(t, func(c *config.Config) { c.MaxTotalBytes = 1 })
	check("storage-full", full.do("POST", "/v1/secrets", body))

	limited := newHarness(t, func(c *config.Config) { c.RatePerMin = 1 })
	var last *httptest.ResponseRecorder
	for range 6 { // a rajada mínima é 5
		last = limited.do("POST", "/v1/secrets", body)
	}
	check("rate-limited", last)

	broken := &harness{t: t, h: New(Options{Store: brokenStore{}, Config: baseConfig()})}
	check("unhealthy", broken.do("GET", "/healthz", ""))
	check("internal", broken.do("POST", "/v1/secrets", body))

	if got, want := slices.Sorted(maps.Keys(seen)), slices.Sorted(maps.Keys(problemSlugs)); !slices.Equal(got, want) {
		t.Errorf("slugs exercitados %v, esperados %v", got, want)
	}
}

// Pega um slug novo que ninguém registrou: lê as chamadas a writeProblem.
func TestNoUnlistedProblemSlug(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if fn, ok := call.Fun.(*ast.Ident); !ok || fn.Name != "writeProblem" {
				return true
			}
			lit, ok := call.Args[2].(*ast.BasicLit)
			if !ok {
				t.Errorf("%s: o slug de writeProblem deve ser uma string literal", name)
				return true
			}
			slug, _ := strconv.Unquote(lit.Value)
			used[slug] = true
			return true
		})
	}
	if got, want := slices.Sorted(maps.Keys(used)), slices.Sorted(maps.Keys(problemSlugs)); !slices.Equal(got, want) {
		t.Errorf("slugs no código %v, registrados %v", got, want)
	}
}
