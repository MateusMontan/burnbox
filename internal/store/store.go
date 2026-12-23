// Package store guarda o texto cifrado dos segredos. Ele nunca vê chaves nem
// texto claro: só blobs opacos, validade e contagem de leituras.
//
// REGRA DE ARQUITETURA: este pacote não pode importar internal/seal.
package store

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrNotFound cobre três situações idênticas para quem pergunta:
	// inexistente, expirado e já consumido (não criar um oráculo).
	ErrNotFound = errors.New("store: secret not found")

	// ErrQuotaExceeded indica que a cota total de armazenamento foi atingida.
	ErrQuotaExceeded = errors.New("store: storage quota exceeded")
)

// Secret é um segredo cifrado guardado.
type Secret struct {
	ID        string
	Payload   []byte
	CreatedAt time.Time
	ExpiresAt time.Time
	ViewsLeft int
	// Só para os webhooks. Ref deriva do id; CorrelationID é um rótulo opaco.
	Ref           string
	CorrelationID string
}

// Store é a interface de persistência.
type Store interface {
	// Create grava um segredo novo, respeitando a cota total.
	Create(ctx context.Context, s Secret) error

	// Consume registra UMA leitura de forma atômica e devolve o payload.
	// Quando as leituras acabam, o registro é apagado na mesma transação.
	// Devolve ErrNotFound se o segredo não existe, expirou ou já foi consumido.
	Consume(ctx context.Context, id string, now time.Time) (Secret, error)

	// Peek devolve o segredo SEM consumir nenhuma leitura. Serve para o
	// cliente descobrir se há senha ANTES de gastar a leitura (um segredo
	// consumido sem a senha à mão seria perdido). Mesmos erros do Consume.
	Peek(ctx context.Context, id string, now time.Time) (Secret, error)

	// DeleteExpired apaga os segredos vencidos e devolve quantos eram.
	DeleteExpired(ctx context.Context, now time.Time) (int64, error)

	// Ping verifica a conectividade com o armazenamento.
	Ping(ctx context.Context) error

	Close() error
}
