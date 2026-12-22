package ratelimit

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestLimiter(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	ctx := context.Background()
	l := New(rdb, "rl:", 3, time.Minute)

	for i := 1; i <= 3; i++ {
		ok, err := l.Allow(ctx, "ip-1")
		if err != nil || !ok {
			t.Fatalf("hit %d: want allowed, got ok=%v err=%v", i, ok, err)
		}
	}
	if ok, _ := l.Allow(ctx, "ip-1"); ok {
		t.Fatal("4th hit must be rejected")
	}
	if ok, _ := l.Allow(ctx, "ip-2"); !ok {
		t.Fatal("other key must not be affected")
	}

	mr.FastForward(time.Minute + time.Second)
	if ok, _ := l.Allow(ctx, "ip-1"); !ok {
		t.Fatal("after window the counter must reset")
	}
}