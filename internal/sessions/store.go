package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

var ErrNotFound = errors.New("sessions: not found")

type Data struct {
	UserID    uuid.UUID `json:"user_id"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
}

type Store struct {
	rdb    *redis.Client
	ttl    time.Duration
	maxAge time.Duration
	now    func() time.Time
}

func NewStore(rdb *redis.Client, ttl, maxAge time.Duration) *Store {
	return &Store{rdb: rdb, ttl: ttl, maxAge: maxAge, now: time.Now}
}

func (s *Store) Create(ctx context.Context, userID uuid.UUID, role string) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("session: random id: %w", err)
	}
	raw := base64.RawURLEncoding.EncodeToString(b)
	h := hashID(raw)

	data, err := json.Marshal((Data{UserID: userID, Role: role, CreatedAt: s.now()}))
	if err != nil {
		return "", err
	}

	ttl := min(s.ttl, s.maxAge)
	_, err = s.rdb.TxPipelined(ctx, func(p redis.Pipeliner) error {
		p.Set(ctx, sessKey(h), data, ttl)
		p.SAdd(ctx, idxKey(userID), h)
		p.Expire(ctx, idxKey(userID), s.maxAge)
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("session: create: %w", err)
	}
	return raw, nil
}

func (s *Store) Get(ctx context.Context, raw string) (*Data, error) {
	d, err := s.Load(ctx, raw)
	if err != nil {
		return nil, err
	}

	remaining := d.CreatedAt.Add(s.maxAge).Sub(s.now())
	if remaining <= 0 {
		_ = s.Destroy(ctx, raw)
		return nil, ErrNotFound
	}
	if err := s.rdb.Expire(ctx, sessKey(hashID(raw)), min(s.ttl, remaining)).Err(); err != nil {
		return nil, fmt.Errorf("session: extend: %w", err)
	}
	return d, nil
}

func (s *Store) Destroy(ctx context.Context, raw string) error {
	d, err := s.Load(ctx, raw)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	h := hashID(raw)
	_, err = s.rdb.TxPipelined(ctx, func(p redis.Pipeliner) error {
		p.Del(ctx, sessKey(h))
		p.SRem(ctx, idxKey(d.UserID), h)
		return nil
	})
	return err
}

func (s *Store) DestroyAllForUser(ctx context.Context, userID uuid.UUID) error {
	hashes, err := s.rdb.SMembers(ctx, idxKey(userID)).Result()
	if err != nil {
		return fmt.Errorf("session: list: %w", err)
	}
	keys := make([]string, 0, len(hashes)+1)
	for _, h := range hashes {
		keys = append(keys, sessKey(h))
	}
	keys = append(keys, idxKey(userID))
	return s.rdb.Del(ctx, keys...).Err()
}

func (s *Store) Load(ctx context.Context, raw string) (*Data, error) {
	if raw == "" {
		return nil, ErrNotFound
	}
	b, err := s.rdb.Get(ctx, sessKey(hashID(raw))).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("session: get: %w", err)
	}
	var d Data
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("session: decode: %w", err)
	}
	return &d, nil
}

func hashID(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func sessKey(hash string) string { return "sess:" + hash }

func idxKey(userID uuid.UUID) string { return "user_sessions:" + userID.String() }
