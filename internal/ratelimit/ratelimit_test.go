package ratelimit

import (
	"net/http"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

func TestAllowsBurstThenBlocks(t *testing.T) {
	l := New(60, 3) // 1 por segundo, rajada de 3
	for i := range 3 {
		if ok, _ := l.Allow("ip", t0); !ok {
			t.Fatalf("requisição %d da rajada deveria passar", i+1)
		}
	}
	ok, wait := l.Allow("ip", t0)
	if ok {
		t.Fatal("a 4ª requisição deveria ser bloqueada")
	}
	if wait <= 0 || wait > 2*time.Second {
		t.Fatalf("Retry-After estranho: %v", wait)
	}
}

func TestRefills(t *testing.T) {
	l := New(60, 1)
	l.Allow("ip", t0)
	if ok, _ := l.Allow("ip", t0); ok {
		t.Fatal("deveria estar bloqueado")
	}
	if ok, _ := l.Allow("ip", t0.Add(1100*time.Millisecond)); !ok {
		t.Fatal("deveria ter reabastecido depois de 1 s")
	}
}

func TestKeysAreIndependent(t *testing.T) {
	l := New(60, 1)
	l.Allow("a", t0)
	if ok, _ := l.Allow("b", t0); !ok {
		t.Fatal("chaves diferentes não podem se afetar")
	}
}

func TestDisabled(t *testing.T) {
	l := New(0, 1)
	for range 1000 {
		if ok, _ := l.Allow("ip", t0); !ok {
			t.Fatal("limite desligado não deveria bloquear")
		}
	}
}

func TestSweepRemovesIdleBuckets(t *testing.T) {
	l := New(60, 1)
	l.Allow("a", t0)
	l.Allow("b", t0.Add(2*time.Minute)) // dispara a varredura
	l.mu.Lock()
	_, stillThere := l.buckets["a"]
	l.mu.Unlock()
	if stillThere {
		t.Fatal("balde ocioso deveria ter sido removido")
	}
}

func TestKeyGroupsIPv6By64(t *testing.T) {
	cases := map[string]string{
		"203.0.113.9":                  "203.0.113.9",
		"::ffff:203.0.113.9":           "203.0.113.9",
		"2001:db8:1:2:aaaa::1":         "2001:db8:1:2::/64",
		"2001:db8:1:2:bbbb:cccc::ffff": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":              "2001:db8:1:3::/64",
		"fe80::1%eth0":                 "fe80::/64",
		"não-é-ip":                     "não-é-ip",
	}
	for in, want := range cases {
		if got := Key(in); got != want {
			t.Errorf("Key(%q) = %q, esperado %q", in, got, want)
		}
	}
}

func TestIPv6RotationDoesNotEscapeLimit(t *testing.T) {
	l := New(60, 2)
	allowed := 0
	for i := range 50 { // 50 endereços diferentes dentro do mesmo /64
		ip := "2001:db8:1:2::" + strconv.Itoa(i+1)
		if ok, _ := l.Allow(Key(ip), t0); ok {
			allowed++
		}
	}
	if allowed != 2 {
		t.Fatalf("passaram %d requisições, esperado só a rajada de 2", allowed)
	}
}

func TestFullMapDoesNotSweepOnEveryRequest(t *testing.T) {
	l := New(60, 1)
	for i := range maxKeys + 5000 { // enche o mapa e passa do teto, tudo no mesmo instante
		l.Allow("k"+strconv.Itoa(i), t0)
	}
	if l.sweeps > 3 {
		t.Fatalf("%d varreduras em um único instante: custo O(n) por requisição", l.sweeps)
	}
	if ok, _ := l.Allow("outra-chave-nova", t0); ok {
		t.Fatal("com o mapa cheio, chaves novas devem ser recusadas")
	}
}

func req(remote string, xff ...string) *http.Request {
	r, _ := http.NewRequest("GET", "http://x/", nil)
	r.RemoteAddr = remote
	for _, v := range xff {
		r.Header.Add("X-Forwarded-For", v)
	}
	return r
}

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	cases := []struct {
		name string
		r    *http.Request
		want string
	}{
		{"sem proxy", req("203.0.113.9:5555"), "203.0.113.9"},
		{"cliente forja o cabeçalho sem proxy confiável", req("203.0.113.9:5555", "1.2.3.4"), "203.0.113.9"},
		{"proxy confiável, 1 salto", req("10.0.0.1:80", "198.51.100.7"), "198.51.100.7"},
		{"cliente tenta forjar à esquerda", req("10.0.0.1:80", "6.6.6.6, 198.51.100.7"), "198.51.100.7"},
		{"dois proxies confiáveis", req("10.0.0.1:80", "198.51.100.7, 10.0.0.2"), "198.51.100.7"},
		{"cabeçalhos repetidos", req("10.0.0.1:80", "6.6.6.6", "198.51.100.7"), "198.51.100.7"},
		{"lixo no cabeçalho", req("10.0.0.1:80", "não-é-ip"), "10.0.0.1"},
		{"proxy sem cabeçalho", req("10.0.0.1:80"), "10.0.0.1"},
		{"ipv6", req("[2001:db8::1]:443"), "2001:db8::1"},
	}
	for _, c := range cases {
		if got := ClientIP(c.r, trusted); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
