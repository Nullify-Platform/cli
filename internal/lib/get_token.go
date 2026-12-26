package lib

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/logger"
)

var ErrNoToken = errors.New("no token detected")

var (
	errRouterGitHubExchange     = errors.New("GitHub token exchange is not available through nullify.ai - set --host or NULLIFY_HOST to <instance>.nullify.ai")
	errSelfHostedGitHubExchange = errors.New("a self-hosted installation does not exchange GitHub tokens: set NULLIFY_TOKEN to the token of a service account")
)

type githubToken struct {
	Token string `json:"accessToken"`
}

// githubTokenURL is the exchange endpoint on the instance's API. The bare
// instance name ("acme.nullify.ai") is not the API: it points at the
// marketing site, so the exchange must name "api.acme.nullify.ai". It is a var
// so tests can point it at a local server.
var githubTokenURL = func(nullifyHost string) string {
	return instance.BaseURL(nullifyHost) + "/auth/github_token"
}

// GetNullifyToken resolves a token from the first source that provides one:
// the --nullify-token flag, NULLIFY_TOKEN, a GitHub token exchange in GitHub
// Actions, or the stored credentials.
func GetNullifyToken(
	ctx context.Context,
	nullifyHost string,
	nullifyTokenFlag string,
	githubTokenFlag string,
) (string, error) {
	return resolveNullifyToken(ctx, nullifyHost, nullifyTokenFlag, githubTokenFlag, false)
}

// RefreshNullifyToken resolves a token the same way as GetNullifyToken but
// insists on a freshly minted one, bypassing the stored expiry. Sources that
// yield a fixed string return ErrTokenNotRefreshable.
func RefreshNullifyToken(
	ctx context.Context,
	nullifyHost string,
	nullifyTokenFlag string,
	githubTokenFlag string,
) (string, error) {
	return resolveNullifyToken(ctx, nullifyHost, nullifyTokenFlag, githubTokenFlag, true)
}

func resolveNullifyToken(
	ctx context.Context,
	nullifyHost string,
	nullifyTokenFlag string,
	githubTokenFlag string,
	force bool,
) (string, error) {
	// 1. Command-line flag
	if nullifyTokenFlag != "" {
		if force {
			return "", client.ErrTokenNotRefreshable
		}
		logger.L(ctx).Debug("using token from flag")
		return nullifyTokenFlag, nil
	}

	// 2. Environment variable
	token := os.Getenv("NULLIFY_TOKEN")
	if token != "" {
		if force {
			return "", client.ErrTokenNotRefreshable
		}
		logger.L(ctx).Debug("using token from env")
		return token, nil
	}

	// 3. GitHub token exchange in GitHub Actions
	if os.Getenv("GITHUB_ACTIONS") == "true" &&
		githubTokenFlag != "" &&
		os.Getenv("GITHUB_REPOSITORY") != "" {
		if auth.IsRouterHost(nullifyHost) {
			return "", errRouterGitHubExchange
		}
		if instance.IsSelfHosted(nullifyHost) {
			return "", errSelfHostedGitHubExchange
		}

		repo := os.Getenv("GITHUB_REPOSITORY")

		logger.L(ctx).Debug(
			"exchanging github actions token for a nullify token",
			logger.String("repository", repo),
		)

		parts := strings.Split(repo, "/")

		if len(parts) != 2 {
			return "", fmt.Errorf("invalid repository: %s", repo)
		}

		owner := parts[0]

		// Send the PAT in a POST body, never the URL, so it can't leak into
		// access logs or proxies. (The backend retains GET for older CLIs.)
		reqBody, err := json.Marshal(map[string]string{"owner": owner, "token": githubTokenFlag})
		if err != nil {
			return "", err
		}
		tokenURL := githubTokenURL(nullifyHost)

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, bytes.NewReader(reqBody))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/json")

		// The body carries the GitHub token: a redirect is never followed,
		// since a 307 would replay it to wherever the Location points.
		httpClient := &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		res, err := httpClient.Do(req)
		if err != nil {
			return "", err
		}
		defer res.Body.Close()

		if res.StatusCode != http.StatusOK {
			return "", client.HandleError(res)
		}

		var token githubToken
		err = json.NewDecoder(res.Body).Decode(&token)
		if err != nil {
			return "", err
		}

		logger.L(ctx).Debug(
			"exchanged github actions token for a nullify token",
			logger.String("repository", repo),
		)

		return token.Token, nil
	}

	// 4. Stored credentials from ~/.nullify/credentials.json
	getStored := auth.GetValidToken
	if force {
		getStored = auth.ForceRefreshToken
	}
	storedToken, err := getStored(ctx, nullifyHost)
	if force && errors.Is(err, auth.ErrNotRefreshable) {
		return "", client.ErrTokenNotRefreshable
	}
	if err == nil && storedToken != "" {
		logger.L(ctx).Debug("using token from stored credentials")
		return storedToken, nil
	}
	if err != nil {
		return "", fmt.Errorf("stored credentials: %w", err)
	}

	return "", ErrNoToken
}
