package oauthlogin

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/github"
)

var (
	ErrInvalidState    = errors.New("oauthlogin: invalid or expired state")
	ErrNoVerifiedEmail = errors.New("oauthlogin: no verified primary email")
)

const stateTTL = 10 * time.Minute

type Profile struct {
	ProviderUserID string
	Email          string
}

type GitHub struct {
	conf *oauth2.Config
	rdb  *redis.Client
}

func NewGitHub(rdb *redis.Client, clientID, clientSecret, redirectURL string) *GitHub {
	return &GitHub{
		rdb: rdb,
		conf: &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURL,
			Scopes:       []string{"read:user", "user:email"},
			Endpoint:     github.Endpoint,
		},
	}
}

func (g *GitHub) Begin(ctx context.Context) (string, error) {
	state, err := randomToken()
	if err != nil {
		return "", err
	}
	verifier := oauth2.GenerateVerifier()
	if err := g.rdb.Set(ctx, stateKey(state), verifier, stateTTL).Err(); err != nil {
		return "", fmt.Errorf("oauthlogin: save state: %w", err)
	}
	return g.conf.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier)), nil
}

func (g *GitHub) Complete(ctx context.Context, state, code string) (*Profile, error) {
	verifier, err := g.rdb.GetDel(ctx, stateKey(state)).Result()
	if errors.Is(err, redis.Nil) {
		return nil, ErrInvalidState
	}
	if err != nil {
		return nil, fmt.Errorf("oauthlogin: take state: %w", err)
	}

	tok, err := g.conf.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, fmt.Errorf("oauthlogin: exchange: %w", err)
	}

	client := g.conf.Client(ctx, tok)
	client.Timeout = 10 * time.Second

	var me struct {
		ID int64 `json:"id"`
	}
	if err := getJSON(ctx, client, "https://api.github.com/user", &me); err != nil {
		return nil, err
	}

	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := getJSON(ctx, client, "https://api.github.com/user/emails", &emails); err != nil {
		return nil, err
	}
	for _, e := range emails {
		if e.Primary && e.Verified {
			return &Profile{
				ProviderUserID: strconv.FormatInt(me.ID, 10),
				Email:          strings.ToLower(strings.TrimSpace(e.Email)),
			}, nil
		}
	}
	return nil, ErrNoVerifiedEmail
}

func getJSON(ctx context.Context, client *http.Client, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("oauthlogin: github request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("oauthlogin: github %s: status %d", url, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func stateKey(state string) string { return "oauth:state:" + state }