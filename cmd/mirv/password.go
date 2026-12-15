// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/crypto/argon2"
)

const passwordParams = "$argon2id$v=19$m=65536,t=3,p=1$"

func hashPassword(password string) (string, error) {
	if len(password) < 12 || len(password) > 1024 {
		return "", errors.New("password must be 12–1024 bytes")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, 3, 65536, 1, 32)
	b := base64.RawStdEncoding
	return passwordParams + b.EncodeToString(salt) + "$" + b.EncodeToString(key), nil
}

func verifyPassword(password, encoded string) bool {
	if len(password) > 1024 {
		return false
	}
	tail, ok := strings.CutPrefix(encoded, passwordParams)
	if !ok {
		return false
	}
	parts := strings.Split(tail, "$")
	if len(parts) != 2 {
		return false
	}
	b := base64.RawStdEncoding
	salt, e1 := b.DecodeString(parts[0])
	expected, e2 := b.DecodeString(parts[1])
	if e1 != nil || e2 != nil || len(salt) != 16 || len(expected) != 32 {
		return false
	}
	actual := argon2.IDKey([]byte(password), salt, 3, 65536, 1, 32)
	return subtle.ConstantTimeCompare(actual, expected) == 1
}
