package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// JWK represents a JSON Web Key.
type JWK struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// JWKS represents a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// call represents an in-flight or completed singleflight call.
type call struct {
	wg  sync.WaitGroup
	val interface{}
	err error
}

// Group represents a class of work and forms a namespace in which
// units of work can be executed with duplicate suppression.
type Group struct {
	mu sync.Mutex
	m  map[string]*call
}

// Do executes and returns the results of the given function, making
// sure that only one execution is in-flight for a given key at a time.
func (g *Group) Do(key string, fn func() (interface{}, error)) (interface{}, error) {
	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[string]*call)
	}
	if c, ok := g.m[key]; ok {
		g.mu.Unlock()
		c.wg.Wait()
		return c.val, c.err
	}
	c := new(call)
	c.wg.Add(1)
	g.m[key] = c
	g.mu.Unlock()

	c.val, c.err = fn()

	g.mu.Lock()
	delete(g.m, key)
	g.mu.Unlock()

	c.wg.Done()
	return c.val, c.err
}

// JWKSCache manages the caching of JWKS.
type JWKSCache struct {
	mu          sync.RWMutex
	jwksURL     string
	client      *http.Client
	defaultTTL  time.Duration
	minInterval time.Duration

	keys        map[string]JWK
	expiry      time.Time
	lastRefresh time.Time

	sfGroup Group
}

// NewJWKSCache creates a new JWKSCache.
func NewJWKSCache(jwksURL string, client *http.Client, defaultTTL time.Duration) *JWKSCache {
	if client == nil {
		client = http.DefaultClient
	}
	if defaultTTL <= 0 {
		defaultTTL = 15 * time.Minute
	}
	return &JWKSCache{
		jwksURL:     jwksURL,
		client:      client,
		defaultTTL:  defaultTTL,
		minInterval: 10 * time.Second,
		keys:        make(map[string]JWK),
	}
}

// GetJWK retrieves a JWK by its key ID (kid).
func (c *JWKSCache) GetJWK(ctx context.Context, kid string) (JWK, error) {
	c.mu.RLock()
	key, exists := c.keys[kid]
	expired := time.Now().After(c.expiry)
	c.mu.RUnlock()

	if exists && !expired {
		return key, nil
	}

	// Trigger singleflight refresh
	_, err := c.sfGroup.Do("refresh", func() (interface{}, error) {
		c.mu.Lock()
		key, exists = c.keys[kid]
		expired = time.Now().After(c.expiry)

		now := time.Now()
		// Only fetch if expired or if the key is missing and we haven't refreshed too recently
		shouldFetch := expired || (!exists && now.Sub(c.lastRefresh) > c.minInterval)
		c.mu.Unlock()

		if !shouldFetch {
			return nil, nil
		}

		jwks, ttl, err := c.fetchJWKS(ctx)
		if err != nil {
			return nil, err
		}

		c.mu.Lock()
		c.keys = make(map[string]JWK)
		for _, k := range jwks.Keys {
			c.keys[k.Kid] = k
		}
		c.expiry = time.Now().Add(ttl)
		c.lastRefresh = time.Now()
		c.mu.Unlock()

		return nil, nil
	})

	c.mu.RLock()
	defer c.mu.RUnlock()

	key, exists = c.keys[kid]
	if exists {
		return key, nil
	}

	if err != nil {
		return JWK{}, fmt.Errorf("failed to fetch JWKS: %w", err)
	}
	return JWK{}, fmt.Errorf("key %s not found in JWKS", kid)
}

func (c *JWKSCache) fetchJWKS(ctx context.Context) (*JWKS, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.jwksURL, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	var jwks JWKS
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return nil, 0, err
	}

	ttl := c.defaultTTL
	if cc := resp.Header.Get("Cache-Control"); cc != "" {
		if d, ok := parseCacheControl(cc); ok {
			ttl = d
		}
	} else if exp := resp.Header.Get("Expires"); exp != "" {
		if t, ok := parseExpires(exp); ok {
			ttl = time.Until(t)
			if ttl < 0 {
				ttl = 0
			}
		}
	}

	return &jwks, ttl, nil
}

func parseCacheControl(header string) (time.Duration, bool) {
	if header == "" {
		return 0, false
	}
	parts := strings.Split(header, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "max-age=") {
			secondsStr := strings.TrimPrefix(part, "max-age=")
			seconds, err := strconv.Atoi(secondsStr)
			if err == nil && seconds >= 0 {
				return time.Duration(seconds) * time.Second, true
			}
		}
	}
	return 0, false
}

func parseExpires(header string) (time.Time, bool) {
	if header == "" {
		return time.Time{}, false
	}
	t, err := http.ParseTime(header)
	if err == nil {
		return t, true
	}
	return time.Time{}, false
}

// ParseRSAPublicKey parses an RSA public key from a JWK.
func ParseRSAPublicKey(jwk JWK) (*rsa.PublicKey, error) {
	if jwk.Kty != "RSA" {
		return nil, fmt.Errorf("unsupported key type: %s", jwk.Kty)
	}

	nBytes, err := base64.RawURLEncoding.DecodeString(jwk.N)
	if err != nil {
		return nil, fmt.Errorf("failed to decode modulus: %w", err)
	}

	eBytes, err := base64.RawURLEncoding.DecodeString(jwk.E)
	if err != nil {
		return nil, fmt.Errorf("failed to decode exponent: %w", err)
	}

	var e int
	for _, b := range eBytes {
		e = (e << 8) | int(b)
	}

	n := new(big.Int).SetBytes(nBytes)

	return &rsa.PublicKey{
		N: n,
		E: e,
	}, nil
}

// VerifyJWT verifies a JWT token using the JWKSCache.
func VerifyJWT(ctx context.Context, tokenString string, cache *JWKSCache) (map[string]interface{}, error) {
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid token format")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("failed to decode header: %w", err)
	}

	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("failed to parse header: %w", err)
	}

	if header.Alg != "RS256" {
		return nil, fmt.Errorf("unsupported algorithm: %s", header.Alg)
	}

	jwk, err := cache.GetJWK(ctx, header.Kid)
	if err != nil {
		return nil, fmt.Errorf("failed to get key for kid %s: %w", header.Kid, err)
	}

	pubKey, err := ParseRSAPublicKey(jwk)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	signingInput := parts[0] + "." + parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("failed to decode signature: %w", err)
	}

	hasher := sha256.New()
	hasher.Write([]byte(signingInput))
	hashed := hasher.Sum(nil)

	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, hashed, sig); err != nil {
		return nil, fmt.Errorf("signature verification failed: %w", err)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("failed to decode payload: %w", err)
	}

	var claims map[string]interface{}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("failed to parse claims: %w", err)
	}

	if expVal, ok := claims["exp"]; ok {
		var exp int64
		switch v := expVal.(type) {
		case float64:
			exp = int64(v)
		case int64:
			exp = v
		}
		if time.Now().Unix() > exp {
			return nil, fmt.Errorf("token is expired")
		}
	}

	return claims, nil
}

func main() {
	fmt.Println("JWKS Cache and Verification Library initialized.")
}
