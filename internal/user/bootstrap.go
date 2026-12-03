package user

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/SephirothGit/auth-gateway/internal/password"
)

// Creates first admin if not exist
func BootstrapAdmin(ctx context.Context, repo *Repository, email, plain string, log *slog.Logger) error {
	if email == "" {
		return nil
	}
	email = NormalizeEmail(email)

	if err := password.Validate(plain); err != nil {
		return fmt.Errorf("bootstrap admin: %v", err)
	}

	_, err := repo.GetByEmail(ctx, email)
	switch {
	case err == nil:
		log.Info("bootstrap admin: user already exists, skipping", "email", email)
		return nil
	case !errors.Is(err, ErrNotFound):
		return err
	}

	hash, err := password.Hash(plain)
	if err != nil {
		return err
	}
	created, err := repo.CreateAdmin(ctx, email, hash)
	if err != nil {
		return err
	}
	if created {
		log.Info("bootstrap admin: created", "email", email)
	}
	return nil
}
