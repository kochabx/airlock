package dlp

import (
	"slices"
	"strings"
	"unicode"
)

func splitIdentifier(key string) []string {
	if key == "" {
		return nil
	}
	var stack [8]string
	words := stack[:0]
	start := 0
	hasUpper := false
	var previous rune
	for i, r := range key {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			if start < i {
				w := key[start:i]
				if hasUpper {
					w = strings.ToLower(w)
				}
				words = append(words, w)
			}
			start = i + 1
			for start < len(key) && key[start]&0xc0 == 0x80 {
				start++
			}
			hasUpper = false
			previous = 0
			continue
		}
		isUpper := unicode.IsUpper(r)
		nextLower := i+1 < len(key) && key[i+1] >= 'a' && key[i+1] <= 'z'
		if start < i && isUpper && (unicode.IsLower(previous) || unicode.IsUpper(previous) && nextLower) {
			w := key[start:i]
			if hasUpper {
				w = strings.ToLower(w)
			}
			words = append(words, w)
			start = i
			hasUpper = false
		}
		if isUpper {
			hasUpper = true
		}
		previous = r
	}
	if start < len(key) {
		w := key[start:]
		if hasUpper {
			w = strings.ToLower(w)
		}
		words = append(words, w)
	}
	return words
}

func classifyKey(key string) (int, string) {
	words := splitIdentifier(key)
	if len(words) == 0 {
		return 0, ""
	}
	head, tail := words[0], words[len(words)-1]
	switch tail {
	case "count", "type", "name", "ref", "id", "len", "length", "ttl", "at", "enabled", "flag", "version", "status", "mode":
		return 0, ""
	}
	switch head {
	case "public", "max", "min", "has", "is", "total", "prompt", "completion":
		return 0, ""
	}
	tier := 0
	info := "CREDENTIAL_SECRET"
	for i, word := range words {
		// Treat plural field names as their singular credential types.
		switch word {
		case "token", "tokens", "cookie", "cookies", "authorization":
			return 1, "CREDENTIAL_TOKEN"
		case "secret", "secrets":
			if i > 0 && words[i-1] == "app" {
				tier = 2
				continue
			}
			return 1, info
		case "password", "passwd", "pwd", "passphrase", "credential", "credentials", "passwords":
			return 1, info
		case "key", "keys":
			if i > 0 && slices.Contains([]string{"api", "access", "secret", "private", "signing", "client", "master",
				"encryption", "session"}, words[i-1]) {
				return 1, info
			}
			tier = 2
		case "auth", "sig", "signature", "sign", "hmac", "cred", "creds", "salt", "nonce", "seed", "webhook", "dsn",
			"oauth", "jwt", "bearer", "api", "private", "session", "access", "license", "verifier", "challenge":
			tier = 2
		}
	}
	switch strings.ToLower(key) {
	case "apikey", "accesskey", "privatekey", "secretkey", "clientkeydata", "sessionkey", "setcookie":
		return 1, info
	}
	return tier, info
}
