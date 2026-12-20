package user

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound   = errors.New("user: not found")
	ErrEmailTaken = errors.New("user: email already taken")
)

type User struct {
	ID           uuid.UUID
	Email        string
	PasswordHash *string // nil у юзеров пришедших через Oauth
	Role         string
	CreatedAt    time.Time
}

type Repository struct {
	pool *pgxpool.Pool
}

func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

func NormalizeEmail(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

const columns = `id, email, password_hash, role, created_at`

func scan(row pgx.Row) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Email, &u.PasswordHash, &u.Role, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// Creates usual user
func (r *Repository) Create(ctx context.Context, email, passwordHash string) (*User, error) {
	u, err := scan(r.pool.QueryRow(ctx, `INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING `+columns,
		email, passwordHash))

	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return nil, ErrEmailTaken
	}
	return u, err
}

func (r *Repository) GetByEmail(ctx context.Context, email string) (*User, error) {
	return scan(r.pool.QueryRow(ctx,
		`SELECT `+columns+` FROM users WHERE lower(email) = lower($1)`, email))
}

func (r *Repository) GetByID(ctx context.Context, id uuid.UUID) (*User, error) {
	return scan(r.pool.QueryRow(ctx, `SELECT `+columns+` FROM users WHERE id = $1`, id))
}

// Creates admin
func (r *Repository) CreateAdmin(ctx context.Context, email, passwordHash string) (bool, error) {
	tag, err := r.pool.Exec(ctx, `
	INSERT INTO users (email, password_hash, role) VALUES ($1, $2, 'admin')
	ON CONFLICT(lower(email)) DO NOTHING`, email, passwordHash)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}
