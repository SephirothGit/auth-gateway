package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/SephirothGit/auth-gateway/internal/config"
	"github.com/SephirothGit/auth-gateway/internal/db"
	"github.com/SephirothGit/auth-gateway/internal/httpapi"
	"github.com/SephirothGit/auth-gateway/internal/jwtutil"
	"github.com/SephirothGit/auth-gateway/internal/oauthlogin"
	"github.com/SephirothGit/auth-gateway/internal/ratelimit"
	"github.com/SephirothGit/auth-gateway/internal/rbac"
	"github.com/SephirothGit/auth-gateway/internal/session"
	"github.com/SephirothGit/auth-gateway/internal/tokenclient"
	"github.com/SephirothGit/auth-gateway/internal/user"
	pgxadapter "github.com/pckhoi/casbin-pgx-adapter/v3"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.LoadGateway()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	rdb, err := db.ConnectRedis(ctx, cfg.RedisAddr, cfg.RedisPassword)
	if err != nil {
		return err
	}
	defer rdb.Close()

	clientCert, err := tls.LoadX509KeyPair(cfg.TokenSvcCert, cfg.TokenSvcKey)
	if err != nil {
		return fmt.Errorf("load gateway client cert: %w", err)
	}
	caPEM, err := os.ReadFile(cfg.TokenSvcCA)
	if err != nil {
		return fmt.Errorf("read ca: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return errors.New("ca: no valid certificates in file")
	}
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      caPool,
		ServerName:   cfg.TokenSvcServerName,
		MinVersion:   tls.VersionTLS13,
	}

	tokens, err := tokenclient.Dial(cfg.TokenSvcAddr, tlsConf)
	if err != nil {
		return err
	}
	defer tokens.Close()

	keys, err := tokens.PublicKeys(ctx)
	if err != nil {
		return fmt.Errorf("load token public keys: %w", err)
	}
	verifier := jwtutil.NewVerifier("auth-gateway", "auth-gateway-api")
	verifier.SetKeys(keys)

	users := user.NewRepository(pool)
	if err := user.BootstrapAdmin(ctx, users, cfg.AdminEmail, cfg.AdminPassword, log); err != nil {
		return err
	}
	sessions := session.NewStore(rdb, cfg.SessionTTL, cfg.SessionMaxAge)

	var github *oauthlogin.GitHub
	if cfg.GitHubEnabled() {
		github = oauthlogin.NewGitHub(rdb, cfg.GitHubClientID, cfg.GitHubClientSecret, cfg.GitHubRedirectURL)
	}

	adapter, err := pgxadapter.NewAdapter(
		cfg.DatabaseURL,
		pgxadapter.WithConnectionPool(pool),
		pgxadapter.WithSkipTableCreate(),
	)
	if err != nil {
		return err
	}
	enforcer, err := rbac.NewEnforcer(adapter)
	if err != nil {
		return err
	}

	api := httpapi.NewServer(users, tokens, sessions, httpapi.Options{
		CookieSecure:   cfg.CookieSecure,
		CookieMaxAge:   cfg.SessionMaxAge,
		AllowedOrigins: cfg.AllowedOrigins,
		LoginIP:        ratelimit.New(rdb, "rl:login:ip", 20, time.Minute),
		LoginEmail:     ratelimit.New(rdb, "rl:login:email:", 5, 15*time.Minute),
		RegisterIP:     ratelimit.New(rdb, "rl:register:ip:", 10, time.Hour),
		GitHub:         github,
		Enforcer:       enforcer,
		Verifier:       verifier,
	}, log)

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           api.Router(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("gateway listening", "addr", cfg.HTTPAddr)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	}

	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}
