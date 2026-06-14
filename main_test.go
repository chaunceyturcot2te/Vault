package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func generateKeyPair(t *testing.T) (*rsa.PrivateKey, JWK, string) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate private key: %v", err)
	}

	kid := "key-" + time.Now().Format("150405.000000")
	nStr := base64.RawURLEncoding.EncodeToString(privKey.N.Bytes())

	eVal := privKey.E
	var eBytes []byte
	for eVal > 0 {
		eBytes = append([]byte{byte(eVal & 0xff)}, eBytes...)
		eVal >>= 8
	}
	eStr := base64.RawURLEncoding.EncodeToString(eBytes)

	jwk := JWK{
		Kid: kid,
		Kty: "RSA",
		Alg: "RS256",
		N:   nStr,
		E:   eStr,
	}

	return privKey, jwk, kid
}

func generateJWT(kid string, privKey *rsa.PrivateKey) (string, error) { 
	header := map[string]string{
		"alg": "RS256",
		"typ": "JWT",
		"kid": kid,
	}
	headerBytes, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	headerB64 := base64.RawURLEncoding.EncodeToString(headerBytes)

	payload := map[string]interface{}{
		"sub": "test-user",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)

	signingInput := headerB64 + "." + payloadB64
	hasher := sha256.New()
	hasher.Write([]byte(signingInput))
	hashed := hasher.Sum(nil)

	sig, err := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, hashed)
	if err != nil {
		return "", err
	}
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)

	return signingInput + "." + sigB64, nil
}

func TestJWKSCacheRotation(t *testing.T) {
	var mu sync.Mutex
	var currentKeys []JWK

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=3600")
		json.NewEncoder(w).Encode(JWKS{Keys: currentKeys})
	}))
	defer server.Close()

	privKeyA, jwkA, kidA := generateKeyPair(t)
	mu.Lock()
	currentKeys = []JWK{jwkA}
	mu.Unlock()

	cache := NewJWKSCache(server.URL, nil, 15*time.Minute)
	cache.minInterval = 0

	tokenA, err := generateJWT(kidA, privKeyA)
	if err != nil {
		t.Fatalf("failed to generate token A: %v", err)
	}

	claims, err := VerifyJWT(context.Background(), tokenA, cache)
	if err != nil {
		t.Fatalf("failed to verify token A: %v", err)
	}
	if claims["sub"] != "test-user" {
		t.Errorf("expected sub to be test-user, got %v", claims["sub"])
	}

	privKeyB, jwkB, kidB := generateKeyPair(t)
	mu.Lock()
	currentKeys = []JWK{jwkB}
	mu.Unlock()

	tokenB, err := generateJWT(kidB, privKeyB)
	if err != nil {
		t.Fatalf("failed to generate token B: %v", err)
	}

	claims, err = VerifyJWT(context.Background(), tokenB, cache)
	if err != nil {
		t.Fatalf("failed to verify token B: %v", err)
	}
	if claims["sub"] != "test-user" {
		t.Errorf("expected sub to be test-user, got %v", claims["sub"])
	}
}

func TestJWKSCacheStampedePrevention(t *testing.T) {
	var mu sync.Mutex
	var fetchCount int

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetchCount++
		mu.Unlock()
		time.Sleep(100 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(JWKS{Keys: []JWK{}})
	}))
	defer server.Close()

	cache := NewJWKSCache(server.URL, nil, 15*time.Minute)
	cache.minInterval = 0

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = cache.GetJWK(context.Background(), "unknown-key")
		}()
	}
	wg.Wait()

	mu.Lock()
	count := fetchCount
	mu.Unlock()

	if count != 1 {
		t.Errorf("expected exactly 1 fetch due to singleflight, got %d", count)
	}
}

func TestJWKSCacheGracefulFallback(t *testing.T) {
	var mu sync.Mutex
	var currentKeys []JWK
	var serverFail bool

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fail := serverFail
		mu.Unlock()

		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		mu.Lock()
		keys := currentKeys
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(JWKS{Keys: keys})
	}))
	defer server.Close()

	privKey, jwk, kid := generateKeyPair(t)
	mu.Lock()
	currentKeys = []JWK{jwk}
	mu.Unlock()

	cache := NewJWKSCache(server.URL, nil, 15*time.Minute)
	cache.minInterval = 0

	_, err := cache.GetJWK(context.Background(), kid)
	if err != nil {
		t.Fatalf("failed to populate cache: %v", err)
	}

	mu.Lock()
	serverFail = true
	mu.Unlock()

	cache.mu.Lock()
	cache.expiry = time.Now().Add(-1 * time.Hour)
	cache.mu.Unlock()

	key, err := cache.GetJWK(context.Background(), kid)
	if err != nil {
		t.Fatalf("expected graceful fallback to cached key, but got error: %v", err)
	}
	if key.Kid != kid {
		t.Errorf("expected key ID %s, got %s", kid, key.Kid)
	}
}
