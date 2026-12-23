// Package link monta e interpreta o link de um segredo:
//
//	https://<host>[/prefixo]/s/<id>#<K em base64url>
//
// O fragmento (#K) nunca é enviado ao servidor por clientes HTTP.
package link

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/url"
	"strings"
)

const (
	idBytes  = 16 // 128 bits
	keyBytes = 32
	idLen    = 22 // base64url de 16 bytes, sem padding
)

// ErrInvalid é genérico de propósito: nunca repete o conteúdo do link
// (que contém a chave) em mensagens de erro.
var ErrInvalid = errors.New("invalid link")

var b64 = base64.RawURLEncoding

// Link é um link já interpretado.
type Link struct {
	Server *url.URL // esquema + host (+ prefixo de caminho opcional)
	ID     string
	Key    []byte
}

// NewID gera um id aleatório de 128 bits.
func NewID() (string, error) {
	b := make([]byte, idBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b64.EncodeToString(b), nil
}

// ValidID informa se s tem o formato de um id (22 caracteres base64url que
// decodificam para 16 bytes).
func ValidID(s string) bool {
	if len(s) != idLen {
		return false
	}
	b, err := b64.DecodeString(s)
	return err == nil && len(b) == idBytes
}

// Build monta o link. server deve ser a base do servidor (ex.: https://burnbox.example).
func Build(server *url.URL, id string, key []byte) (string, error) {
	if !ValidID(id) || len(key) != keyBytes {
		return "", ErrInvalid
	}
	if err := checkServer(server); err != nil {
		return "", err
	}
	u := *server
	u.Path = strings.TrimSuffix(u.Path, "/") + "/s/" + id
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = b64.EncodeToString(key)
	return u.String(), nil
}

// BuildRecipient monta o link de um segredo cifrado para uma chave pública: não
// há chave no link.
func BuildRecipient(server *url.URL, id string) (string, error) {
	if !ValidID(id) {
		return "", ErrInvalid
	}
	if err := checkServer(server); err != nil {
		return "", err
	}
	u := *server
	u.Path = strings.TrimSuffix(u.Path, "/") + "/s/" + id
	u.RawPath, u.RawQuery, u.Fragment = "", "", ""
	return u.String(), nil
}

// Parse interpreta um link com chave. Rejeita http fora de localhost,
// credenciais na URL, query strings e ids ou chaves malformados.
func Parse(raw string) (Link, error) {
	l, err := ParseAny(raw)
	if err != nil {
		return Link{}, err
	}
	if l.Key == nil {
		return Link{}, ErrInvalid
	}
	return l, nil
}

// ParseAny é como Parse, mas aceita o link sem chave (modo destinatário); nesse
// caso Key é nil.
func ParseAny(raw string) (Link, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return Link{}, ErrInvalid
	}
	if err := checkServer(u); err != nil {
		return Link{}, err
	}
	if u.RawQuery != "" {
		return Link{}, ErrInvalid
	}

	var key []byte
	if u.Fragment != "" {
		key, err = b64.DecodeString(u.Fragment)
		if err != nil || len(key) != keyBytes {
			return Link{}, ErrInvalid
		}
	}

	idx := strings.LastIndex(u.Path, "/s/")
	if idx < 0 {
		return Link{}, ErrInvalid
	}
	id := u.Path[idx+len("/s/"):]
	if !ValidID(id) {
		return Link{}, ErrInvalid
	}

	server := &url.URL{Scheme: u.Scheme, Host: u.Host, Path: strings.TrimSuffix(u.Path[:idx], "/")}
	return Link{Server: server, ID: id, Key: key}, nil
}

// ValidateServer aplica à URL base de um servidor as mesmas regras do link.
func ValidateServer(u *url.URL) error { return checkServer(u) }

// checkServer exige https (http só para loopback), host presente e sem
// credenciais embutidas na URL.
func checkServer(u *url.URL) error {
	if u == nil || u.Host == "" || u.User != nil {
		return ErrInvalid
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if IsLoopback(u.Hostname()) {
			return nil
		}
	}
	return ErrInvalid
}

// IsLoopback informa se host é localhost ou um endereço de loopback.
func IsLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
