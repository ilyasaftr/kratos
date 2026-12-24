// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package x

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"net/http"

	"github.com/gorilla/sessions"
	"github.com/pkg/errors"
)

// CookieStore is a sessions.StoreExact that encrypts cookie values with
// AES-256-GCM (CNSA-2.0-aligned), replacing the gorilla securecookie
// codec (AES-CTR + HMAC-SHA-256). Keys are derived per secret with
// HKDF-SHA-512; the first secret encrypts, all secrets can decrypt, so
// rotation prepends the new secret. Values must be strings, which is all
// Kratos stores in cookies.
type CookieStore struct {
	secrets [][]byte
	Options *sessions.Options
}

var _ sessions.StoreExact = (*CookieStore)(nil)

func NewCookieStore(secrets [][]byte) *CookieStore {
	return &CookieStore{
		secrets: secrets,
		Options: &sessions.Options{Path: "/", MaxAge: 86400 * 30},
	}
}

// MaxAge sets the cookie Max-Age, mirroring the gorilla store API.
func (s *CookieStore) MaxAge(age int) {
	s.Options.MaxAge = age
}

func cookieKey(secret []byte) ([]byte, error) {
	return hkdf.Key(sha512.New, secret, nil, "kratos/cookie-encryption", 32)
}

func (s *CookieStore) encode(name string, values map[interface{}]interface{}) (string, error) {
	if len(s.secrets) == 0 {
		return "", errors.New("no cookie secrets configured")
	}
	strValues := make(map[string]string, len(values))
	for k, v := range values {
		ks, ok := k.(string)
		if !ok {
			return "", errors.Errorf("cookie key %v is not a string", k)
		}
		vs, ok := v.(string)
		if !ok {
			return "", errors.Errorf("cookie value for key %q is not a string", ks)
		}
		strValues[ks] = vs
	}
	plain, err := json.Marshal(strValues)
	if err != nil {
		return "", errors.WithStack(err)
	}
	key, err := cookieKey(s.secrets[0])
	if err != nil {
		return "", errors.WithStack(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", errors.WithStack(err)
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return "", errors.WithStack(err)
	}
	sealed := gcm.Seal(nil, nil, plain, []byte(name)) // #nosec G407 -- NewGCMWithRandomNonce generates the nonce internally
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (s *CookieStore) decode(name, value string, values map[interface{}]interface{}) error {
	sealed, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return errors.WithStack(err)
	}
	for _, secret := range s.secrets {
		key, err := cookieKey(secret)
		if err != nil {
			continue
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			continue
		}
		gcm, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			continue
		}
		plain, err := gcm.Open(nil, nil, sealed, []byte(name))
		if err != nil {
			continue
		}
		var strValues map[string]string
		if err := json.Unmarshal(plain, &strValues); err != nil {
			return errors.WithStack(err)
		}
		for k, v := range strValues {
			values[k] = v
		}
		return nil
	}
	return errors.New("cookie could not be decrypted with any configured secret")
}

type cookieRegistryKey struct{}

type cookieRegistry struct {
	sessions map[string]*sessions.Session
}

func registry(r *http.Request) *cookieRegistry {
	if reg, ok := r.Context().Value(cookieRegistryKey{}).(*cookieRegistry); ok {
		return reg
	}
	reg := &cookieRegistry{sessions: make(map[string]*sessions.Session)}
	*r = *r.WithContext(context.WithValue(r.Context(), cookieRegistryKey{}, reg))
	return reg
}

func (s *CookieStore) Get(r *http.Request, name string) (*sessions.Session, error) {
	reg := registry(r)
	if sess, ok := reg.sessions[name]; ok {
		return sess, nil
	}
	sess, err := s.New(r, name)
	reg.sessions[name] = sess
	return sess, err
}

func (s *CookieStore) GetExact(r *http.Request, name string, matcher sessions.Matcher) (*sessions.Session, error) {
	reg := registry(r)
	if sess, ok := reg.sessions[name]; ok && matcher(sess) {
		return sess, nil
	}
	sess, err := s.NewExact(r, name, matcher)
	if err == nil {
		reg.sessions[name] = sess
	}
	return sess, err
}

func (s *CookieStore) New(r *http.Request, name string) (*sessions.Session, error) {
	return s.NewExact(r, name, func(*sessions.Session) bool { return true })
}

func (s *CookieStore) NewExact(r *http.Request, name string, matcher sessions.Matcher) (*sessions.Session, error) {
	sess := sessions.NewSession(s, name)
	opts := *s.Options
	sess.Options = &opts
	sess.IsNew = true
	var decodeErr error
	for _, cookie := range r.Cookies() {
		if cookie.Name != name {
			continue
		}
		candidate := sessions.NewSession(s, name)
		candidate.Options = sess.Options
		if err := s.decode(name, cookie.Value, candidate.Values); err != nil {
			decodeErr = err
			continue
		}
		if matcher(candidate) {
			candidate.IsNew = false
			return candidate, nil
		}
	}
	return sess, decodeErr
}

func (s *CookieStore) Save(r *http.Request, w http.ResponseWriter, sess *sessions.Session) error {
	if !validCookieName(sess.Name()) {
		return errors.Errorf("invalid cookie name %q", sess.Name())
	}
	encoded, err := s.encode(sess.Name(), sess.Values)
	if err != nil {
		return err
	}
	http.SetCookie(w, sessions.NewCookie(sess.Name(), encoded, sess.Options))
	return nil
}

// validCookieName reports whether name is a valid RFC 6265 cookie name.
func validCookieName(name string) bool {
	if name == "" {
		return false
	}
	for _, c := range []byte(name) {
		if c <= ' ' || c >= 0x7f {
			return false
		}
		switch c {
		case '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}':
			return false
		}
	}
	return true
}
