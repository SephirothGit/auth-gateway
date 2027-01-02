package tokenclient

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	tokenv1 "github.com/SephirothGit/auth-gateway/api/gen/token/v1"
)

type Pair struct {
	AccessToken      string
	RefreshToken     string
	AccessExpiresAt  time.Time
	RefreshExpiresAt time.Time
}

type Client struct {
	conn *grpc.ClientConn
	api  tokenv1.TokenServiceClient
}

func Dial(addr string, tlsConf *tls.Config) (*Client, error) {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(tlsConf)))
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn, api: tokenv1.NewTokenServiceClient(conn)}, nil
}

func (c *Client) Close() error { return c.conn.Close() }

func (c *Client) Issue(ctx context.Context, userID uuid.UUID, role string) (*Pair, error) {
	resp, err := c.api.IssueTokens(ctx, &tokenv1.IssueTokensRequest{
		UserId: userID.String(),
		Role:   role,
	})
	if err != nil {
		return nil, err
	}
	return toPair(resp.GetTokens()), nil
}

func (c *Client) Refresh(ctx context.Context, raw string) (*Pair, error) {
	resp, err := c.api.RefreshTokens(ctx, &tokenv1.RefreshTokensRequest{RefreshToken: raw})
	if err != nil {
		return nil, err
	}
	return toPair(resp.GetTokens()), nil
}

func (c *Client) RevokeUser(ctx context.Context, userID uuid.UUID) error {
	_, err := c.api.RevokeUser(ctx, &tokenv1.RevokeUserRequest{UserId: userID.String()})
	return err
}

func toPair(t *tokenv1.TokenPair) *Pair {
	return &Pair{
		AccessToken:      t.GetAccessToken(),
		RefreshToken:     t.GetRefreshToken(),
		AccessExpiresAt:  t.GetAccessExpiresAt().AsTime(),
		RefreshExpiresAt: t.GetRefreshExpiresAt().AsTime(),
	}
}

func (c *Client) PublicKeys(ctx context.Context) (map[string]ed25519.PublicKey, error) {
	resp, err := c.api.GetPublicKeys(ctx, &tokenv1.GetPublicKeysRequest{})
	if err != nil {
		return nil, err
	}
	keys := make(map[string]ed25519.PublicKey, len(resp.Keys))
	for _, k := range resp.Keys {
		keys[k.Kid] = ed25519.PublicKey(k.PublicKey)
	}
	return keys, nil
}
