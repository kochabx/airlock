package dlp

import (
	"slices"
	"strings"
	"unicode"
)

func splitIdentifier(key string) []string {
	var words []string
	start := 0
	var previous rune
	for i, r := range key {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			if start < i {
				words = append(words, strings.ToLower(key[start:i]))
			}
			start = i + 1
			for start < len(key) && key[start]&0xc0 == 0x80 {
				start++
			}
			previous = 0
			continue
		}
		nextLower := i+1 < len(key) && key[i+1] >= 'a' && key[i+1] <= 'z'
		if start < i && unicode.IsUpper(r) && (unicode.IsLower(previous) || unicode.IsUpper(previous) && nextLower) {
			words = append(words, strings.ToLower(key[start:i]))
			start = i
		}
		previous = r
	}
	if start < len(key) {
		words = append(words, strings.ToLower(key[start:]))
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
