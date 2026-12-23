// Comando burnboxd: o servidor HTTP do burnbox. Guarda e entrega texto cifrado;
// nunca decifra nada.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/MateusMontan/burnbox/internal/api"
	"github.com/MateusMontan/burnbox/internal/config"
	"github.com/MateusMontan/burnbox/internal/store"
	"github.com/MateusMontan/burnbox/internal/web"
	"github.com/MateusMontan/burnbox/internal/webhook"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "burnboxd:", err)
		os.Exit(1)
	}
}

func run() error {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	cfg, err := config.FromEnv(os.Getenv)
	if err != nil {
		return err
	}
	var storeOpts []store.Option
	if cfg.WebhookURL != "" {
		storeOpts = append(storeOpts, store.WithEvents())
	}
	st, err := store.OpenSQLite(cfg.DBPath, cfg.MaxTotalBytes, storeOpts...)
	if err != nil {
		return err
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go reapExpired(ctx, st, log)

	if cfg.WebhookURL != "" {
		if cfg.WebhookAllowHTTP {
			log.Warn("BURNBOX_WEBHOOK_ALLOW_HTTP ligado: os avisos podem trafegar sem TLS; use só em rede local")
		}
		worker := webhook.NewWorker(webhook.Options{
			Queue: st, URL: cfg.WebhookURL, Secret: []byte(cfg.WebhookSecret), Logger: log,
		})
		done := make(chan struct{})
		go func() { defer close(done); worker.Run(ctx, time.Second) }()
		// Roda antes do st.Close adiado acima: espera o entregador parar.
		defer func() { stop(); <-done }()
	}

	var site *web.Site
	if cfg.Web {
		var ok bool
		if site, ok = web.Embedded(); !ok {
			log.Warn("página web desativada: este binário foi compilado sem 'go run ./tools/buildweb'")
		}
	}

	srv := &http.Server{
		Addr:    cfg.Addr,
		Handler: api.New(api.Options{Store: st, Config: cfg, Logger: log, Web: site}),
		// Timeouts contra conexões lentas (Slowloris) e clientes pendurados.
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second, // o WebAssembly em rede lenta
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	useTLS := cfg.TLSCert != ""
	if useTLS {
		// Não define CurvePreferences: assim o Go usa o padrão, que já inclui a
		// troca híbrida pós-quântica X25519MLKEM768.
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	} else {
		log.Warn("servindo HTTP sem TLS: coloque um proxy com TLS 1.3 na frente ou defina BURNBOX_TLS_CERT/BURNBOX_TLS_KEY")
	}
	if cfg.APIToken == "" {
		log.Warn("BURNBOX_API_TOKEN não definido: qualquer pessoa que alcance o servidor pode criar segredos")
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("burnboxd iniciado", "addr", cfg.Addr, "tls", useTLS)
		if useTLS {
			errCh <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errCh <- srv.ListenAndServe()
		}
	}()

	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
		log.Info("encerrando")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

// reapExpired apaga segredos vencidos a cada minuto. A leitura já confere a
// validade, então esta limpeza só libera espaço.
func reapExpired(ctx context.Context, st store.Store, log *slog.Logger) {
	sweep := func() {
		n, err := st.DeleteExpired(ctx, time.Now())
		if err != nil && ctx.Err() == nil {
			log.Error("falha ao apagar expirados")
		} else if n > 0 {
			log.Info("segredos expirados apagados", "count", n)
		}
	}
	sweep()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sweep()
		}
	}
}
