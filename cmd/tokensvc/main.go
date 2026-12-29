package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	tokenv1 "github.com/SephirothGit/auth-gateway/api/gen/token/v1"
	"github.com/SephirothGit/auth-gateway/internal/config"
	"github.com/SephirothGit/auth-gateway/internal/db"
	"github.com/SephirothGit/auth-gateway/internal/jwtutil"
	"github.com/SephirothGit/auth-gateway/internal/tokensvc"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.LoadTokenSvc()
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

	priv, err := jwtutil.LoadPrivateKey(cfg.SigningKeyPath)
	if err != nil {
		return err
	}
	signer := jwtutil.NewSigner(priv, cfg.Issuer, cfg.Audience, cfg.AccessTTL)
	svc := tokensvc.NewService(pool, signer, cfg.RefreshTTL)

	go tokensvc.RunCleanup(ctx, pool, cfg.CleanupInterval, log)

	lis, err := net.Listen("tcp", cfg.GRPCAddr)
	if err != nil {
		return err
	}

	cert, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return fmt.Errorf("load tokensvc cert: %w", err)
	}
	caPEM, err := os.ReadFile(cfg.TLSClientCA)
	if err != nil {
		return fmt.Errorf("read ca: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return errors.New("ca: no valid certificates in file")
	}

	creds := credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	})

	srv := grpc.NewServer(grpc.Creds(creds))
	tokenv1.RegisterTokenServiceServer(srv, tokensvc.NewGRPCServer(svc, signer, log))

	go func() {
		<-ctx.Done()
		log.Info("shutting down")
		srv.GracefulStop()
	}()

	log.Info("tokensvc listening", "addr", cfg.GRPCAddr)
	return srv.Serve(lis)
}
