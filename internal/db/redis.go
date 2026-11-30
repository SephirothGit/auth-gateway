package db

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

func ConnectRedis(ctx context.Context, addr, password string) (*redis.Client, error) {
rdb := redis.NewClient(&redis.Options{Addr: addr, Password: password})

pingCtx, cancel := context.WithTimeout(ctx, 5 * time.Second)
defer cancel()
if err := rdb.Ping(pingCtx).Err(); err != nil {
	_ = rdb.Close()
	return nil, fmt.Errorf("db: redis ping: %w", err)
}
return rdb, nil
}