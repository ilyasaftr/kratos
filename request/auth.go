// Copyright © 2023 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package request

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/hashicorp/go-retryablehttp"
)

type (
	noopAuthStrategy  struct{}
	basicAuthStrategy struct {
		user     string
		password string
	}
	apiKeyStrategy struct {
		name  string
		value string
		in    string
	}
	// hmacSHA512Strategy signs the request body with HMAC-SHA-512
	// (CNSA-2.0-aligned webhook signing). The signature header carries
	// "t=<unix>,v1=<hex>" where the MAC covers "<t>.<body>".
	hmacSHA512Strategy struct {
		secret []byte
		header string
	}
	AuthStrategy interface {
		apply(req *retryablehttp.Request) error
	}
)

func authStrategy(typ string, config map[string]any) (AuthStrategy, error) {
	switch typ {
	case "":
		return NewNoopAuthStrategy(), nil
	case "api_key":
		name, ok := config["name"].(string)
		if !ok {
			return nil, fmt.Errorf("api_key auth strategy requires a string name")
		}
		value, ok := config["value"].(string)
		if !ok {
			return nil, fmt.Errorf("api_key auth strategy requires a string value")
		}
		in, _ := config["in"].(string) // in is optional
		return NewAPIKeyStrategy(in, name, value), nil
	case "hmac_sha512":
		secret, ok := config["secret"].(string)
		if !ok || len(secret) < 64 {
			return nil, fmt.Errorf("hmac_sha512 auth strategy requires a string secret of at least 64 characters")
		}
		header, _ := config["header"].(string) // header is optional
		if header == "" {
			header = "X-Klawu-Webhook-Signature"
		}
		return &hmacSHA512Strategy{secret: []byte(secret), header: header}, nil
	case "basic_auth":
		user, ok := config["user"].(string)
		if !ok {
			return nil, fmt.Errorf("basic_auth auth strategy requires a string user")
		}
		password, ok := config["password"].(string)
		if !ok {
			return nil, fmt.Errorf("basic_auth auth strategy requires a string password")
		}
		return NewBasicAuthStrategy(user, password), nil
	}

	return nil, fmt.Errorf("unsupported auth type: %s", typ)
}

func NewNoopAuthStrategy() AuthStrategy {
	return &noopAuthStrategy{}
}

func (c *noopAuthStrategy) apply(_ *retryablehttp.Request) error { return nil }

func NewBasicAuthStrategy(user, password string) AuthStrategy {
	return &basicAuthStrategy{
		user:     user,
		password: password,
	}
}

func (c *basicAuthStrategy) apply(req *retryablehttp.Request) error {
	req.SetBasicAuth(c.user, c.password)
	return nil
}

func NewAPIKeyStrategy(in, name, value string) AuthStrategy {
	return &apiKeyStrategy{
		in:    in,
		name:  name,
		value: value,
	}
}

func (c *apiKeyStrategy) apply(req *retryablehttp.Request) error {
	switch c.in {
	case "cookie":
		req.AddCookie(&http.Cookie{Name: c.name, Value: c.value})
	default:
		// TODO add deprecation warning
		fallthrough
	case "header", "":
		req.Header.Set(c.name, c.value)
	}
	return nil
}

func (c *hmacSHA512Strategy) apply(req *retryablehttp.Request) error {
	body, err := req.BodyBytes()
	if err != nil {
		return err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha512.New, c.secret)
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	req.Header.Set(c.header, "t="+ts+",v1="+hex.EncodeToString(mac.Sum(nil)))
	return nil
}
