package tokensvc_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/SephirothGit/auth-gateway/internal/jwtutil"
	"github.com/SephirothGit/auth-gateway/internal/tokensvc"
)

func startDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()

	c, err := postgres.Run(ctx, "postgres:17-alpine",
		postgres.WithDatabase("tokensvc"),
		postgres.WithUsername("postgres"),
		postgres.WithPassword("test"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(time.Minute)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Terminate(ctx) })

	connStr, err := c.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}

	sqlDB, err := sql.Open("pgx", connStr)
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()

	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.Up(sqlDB, "../../migrations/tokensvc"); err != nil {
		t.Fatal(err)
	}

	pool, err := pgxpool.New(ctx, connStr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func newSigner(t *testing.T) *jwtutil.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return jwtutil.NewSigner(priv, "auth-gateway", "auth-gateway-api", 10*time.Minute)
}

func TestRefreshReuseRevokesFamily(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test, needs Docker")
	}
	ctx := context.Background()
	pool := startDB(t)
	svc := tokensvc.NewService(pool, newSigner(t), 24*time.Hour)

	pair, err := svc.Issue(ctx, uuid.New(), "user")
	if err != nil {
		t.Fatal(err)
	}

	next, err := svc.Refresh(ctx, pair.RefreshToken)
	if err != nil {
		t.Fatalf("first refresh: %v", err)
	}

	if _, err := svc.Refresh(ctx, pair.RefreshToken); !errors.Is(err, tokensvc.ErrInvalidRefresh) {
		t.Fatalf("reuse: want ErrInvalidRefresh, got %v", err)
	}

	if _, err := svc.Refresh(ctx, next.RefreshToken); !errors.Is(err, tokensvc.ErrInvalidRefresh) {
		t.Fatalf("family not revoked: want ErrInvalidRefresh, got %v", err)
	}
}