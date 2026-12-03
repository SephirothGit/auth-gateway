package session

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return NewStore(rdb, time.Hour, 24*time.Hour)
}

func TestCreateGetDestroy(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid := uuid.New()

	id, err := s.Create(ctx, uid, "user")
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.Get(ctx, id)
	if err != nil || d.UserID != uid || d.Role != "user" {
		t.Fatalf("unexpected result: %+v, err=%v", d, err)
	}
	if err := s.Destroy(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestDestroyAllForUser(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	uid := uuid.New()

	a, _ := s.Create(ctx, uid, "user")
	b, _ := s.Create(ctx, uid, "user")
	other, _ := s.Create(ctx, uuid.New(), "user")

	if err := s.DestroyAllForUser(ctx, uid); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{a, b} {
		if _, err := s.Get(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("session muse be destroyed, got %v", err)
		}
	}
	if _, err := s.Get(ctx, other); err != nil {
		t.Fatalf("other users session must survive: %v", err)
	}
}

func TestAbsoluteMaxAge(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	base := time.Now()

	s.now = func() time.Time { return base }
	id, err := s.Create(ctx, uuid.New(), "user")
	if err != nil {
		t.Fatal(err)
	}

	s.now = func() time.Time { return base.Add(25 * time.Hour) }
	if _, err := s.Get(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound after max age, got %v", err)
	}
}
