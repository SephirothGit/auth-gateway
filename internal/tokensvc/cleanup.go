package tokensvc

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func RunCleanup(ctx context.Context, pool *pgxpool.Pool, interval time.Duration, log *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tag, err := pool.Exec(ctx, `DELETE FROM refresh_tokens WHERE expires_at < now()`)
			if err != nil {
				if ctx.Err() == nil {
					log.Error("cleanup refresh tokens", "err", err)
				}
				continue
			}
			log.Info("cleanup refresh tokens", "deleted", tag.RowsAffected())
		}
	}
}