// Package ratelimit limita requisições por cliente (token bucket, em memória)
// e descobre o IP real do cliente de forma segura atrás de proxies.
package ratelimit

import (
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	sweepEvery = time.Minute
	maxKeys    = 100_000
)

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter é um token bucket por chave (normalmente o IP). Seguro para uso concorrente.
type Limiter struct {
	mu        sync.Mutex
	rate      float64 // tokens por segundo
	burst     float64
	buckets   map[string]*bucket
	lastSweep time.Time
	sweeps    int // contador, usado nos testes
}

// New cria um limitador que permite perMinute requisições por minuto por
// chave, com rajada de até burst. perMinute <= 0 desliga o limite.
func New(perMinute, burst int) *Limiter {
	if burst < 1 {
		burst = 1
	}
	return &Limiter{
		rate:    float64(perMinute) / 60,
		burst:   float64(burst),
		buckets: make(map[string]*bucket),
	}
}

// Allow consome um token de key. Se não houver, devolve false e quanto
// esperar até haver.
func (l *Limiter) Allow(key string, now time.Time) (bool, time.Duration) {
	if l.rate <= 0 {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	// Varredura periódica e, se o mapa encheu, no máximo 1 por segundo. Sem esse
	// teto, um atacante com o mapa cheio faria cada requisição custar O(n).
	since := now.Sub(l.lastSweep)
	if since >= sweepEvery || (len(l.buckets) >= maxKeys && since >= time.Second) {
		l.sweep(now)
	}

	b, ok := l.buckets[key]
	if !ok {
		// Sob ataque com milhões de IPs distintos, melhor recusar chaves novas
		// do que estourar a memória do servidor.
		if len(l.buckets) >= maxKeys {
			return false, time.Minute
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}

	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = min(l.burst, b.tokens+elapsed*l.rate)
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
	return false, wait
}

// sweep remove baldes que já se reabasteceram por completo (equivalem a novos).
func (l *Limiter) sweep(now time.Time) {
	l.lastSweep = now
	l.sweeps++
	full := time.Duration(l.burst / l.rate * float64(time.Second))
	for k, b := range l.buckets {
		if now.Sub(b.last) >= full {
			delete(l.buckets, k)
		}
	}
}

// ClientIP devolve o IP do cliente. X-Forwarded-For só é considerado quando a
// conexão vem de um proxy listado em trusted; caso contrário qualquer cliente
// poderia forjar o cabeçalho e escapar do limite.
func ClientIP(r *http.Request, trusted []netip.Prefix) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	remote := ap.Addr().Unmap()
	if !contains(trusted, remote) {
		return remote.String()
	}

	// Percorre da direita para a esquerda: o último proxy confiável acrescentou
	// o IP real do cliente; entradas mais à esquerda podem ter sido forjadas.
	parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			return remote.String() // lixo no cabeçalho: não confiar
		}
		ip = ip.Unmap()
		if !contains(trusted, ip) {
			return ip.String()
		}
	}
	return remote.String()
}

// Key converte um IP na chave do limitador. Endereços IPv6 são agrupados pelo
// prefixo /64: quem recebe uma rede /64 tem 2^64 endereços e, sem o
// agrupamento, burlaria o limite trocando de endereço a cada requisição (e
// ainda encheria a memória do limitador).
func Key(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap().WithZone("")
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return a.String()
}

func contains(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
