package stack

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/CesarManzoCode/sello"
)

// DBURL is the bench Postgres as superuser (deploy/compose.yaml).
const DBURL = "postgres://postgres:root@127.0.0.1:54329/postgres"

// Reset empties every data table of the auth schema with TRUNCATE ... CASCADE.
// auth.schema_migrations, the only migrations table of supabase/auth, is kept.
func Reset(ctx context.Context) error {
	conn, err := pgx.Connect(ctx, DBURL)
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	defer conn.Close(ctx)
	rows, err := conn.Query(ctx, "select tablename from pg_tables where schemaname = 'auth' and tablename <> 'schema_migrations' order by tablename")
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	if len(names) == 0 {
		return errors.New("postgres: no data tables in schema auth")
	}
	tables := make([]string, len(names))
	for i, n := range names {
		tables[i] = pgx.Identifier{"auth", n}.Sanitize()
	}
	if _, err := conn.Exec(ctx, "truncate "+strings.Join(tables, ", ")+" cascade"); err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	return nil
}

// AdminToken signs a service_role JWT with the bench key (RS256, kid of
// GOTRUE_JWT_KEYS in deploy/auth.env).
func AdminToken() (string, error) { return roleToken("service_role") }

// AnonToken signs an anon JWT with the bench key: the API key that the
// supabase-js harness passes to createClient.
func AnonToken() (string, error) { return roleToken("anon") }

func roleToken(role string) (string, error) {
	key, err := JWTKey()
	if err != nil {
		return "", err
	}
	now := time.Now().Unix()
	b64 := base64.RawURLEncoding.EncodeToString
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "sello-test-jwt"})
	claims, _ := json.Marshal(map[string]any{"role": role, "iat": now, "exp": now + 3600})
	signing := b64(header) + "." + b64(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + b64(sig), nil
}

// JWTKey is the RSA key the bench signs its JWTs with (deploy/keys/jwt.key).
func JWTKey() (*rsa.PrivateKey, error) {
	return rsaKey("deploy/keys/jwt.key")
}

// IDPOIDCKey is the RSA key the OIDC fixtures sign ID tokens with
// (deploy/keys/idp-oidc.key); the fixtures publish its public half in the JWKS.
func IDPOIDCKey() (*rsa.PrivateKey, error) {
	return rsaKey("deploy/keys/idp-oidc.key")
}

func rsaKey(path string) (*rsa.PrivateKey, error) {
	data, err := sello.Files.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New(path + ": no PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New(path + ": not an RSA key")
	}
	return key, nil
}

// reuseVar is SecurityConfiguration.RefreshTokenReuseInterval, an int in
// seconds with no default tag (internal/conf/configuration.go:935 of v2.199.0),
// so the server runs with 0 when it is unset.
const reuseVar = "GOTRUE_SECURITY_REFRESH_TOKEN_REUSE_INTERVAL"

// ReuseWindow is the refresh token reuse window the bench runs version with:
// reuseVar from deploy/auth.env, overridden by deploy/auth-<version>.env as
// in deploy/compose.yaml, and 0 when neither sets it.
func ReuseWindow(version string) (time.Duration, error) {
	if version == "" {
		version = DefaultVersion
	}
	secs := 0
	for _, name := range []string{"deploy/auth.env", "deploy/auth-" + version + ".env"} {
		data, err := sello.Files.ReadFile(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		for _, line := range strings.Split(string(data), "\n") {
			v, ok := strings.CutPrefix(strings.TrimSpace(line), reuseVar+"=")
			if !ok {
				continue
			}
			if secs, err = strconv.Atoi(v); err != nil {
				return 0, fmt.Errorf("%s: %s: %w", name, reuseVar, err)
			}
		}
	}
	return time.Duration(secs) * time.Second, nil
}
