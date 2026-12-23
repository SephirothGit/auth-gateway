package user

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
)

func (r *Repository) FindByIdentity(ctx context.Context, provider, providerUserID string) (*User, error) {
	return scan(r.pool.QueryRow(ctx, `
		SELECT `+columns+` FROM users
		WHERE id = (SELECT user_id FROM identities WHERE provider = $1 AND provider_user_id = $2)`,
		provider, providerUserID))
}

func (r *Repository) CreateWithIdentity(ctx context.Context, email, provider, providerUserID string) (*User, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	u, err := scan(tx.QueryRow(ctx,
		`INSERT INTO users (email) VALUES ($1) RETURNING `+columns, email))
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrEmailTaken
		}
		return nil, err
	}

	if _, err := tx.Exec(ctx,
		`INSERT INTO identities (user_id, provider, provider_user_id) VALUES ($1, $2, $3)`,
		u.ID, provider, providerUserID); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return u, nil
}