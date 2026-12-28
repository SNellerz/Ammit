// Package secrets contains dependency-free heuristics shared by command output
// and security rules.
package secrets

import "strings"

// Hints are substrings that commonly identify sensitive environment keys.
var Hints = []string{"SECRET", "PASSWORD", "TOKEN", "KEY", "CREDENTIAL", "PASSWD", "PWD", "PRIVATE", "AUTH", "SESSION", "COOKIE", "DSN", "DATABASE_URL", "CONNECTION_STRING"}

// notSecret holds well-known variables that contain a hint but never a secret.
var notSecret = map[string]bool{
	"NODE_TLS_REJECT_UNAUTHORIZED": true, "PWD": true, "OLDPWD": true, "SSH_AUTH_SOCK": true,
}

// SensitiveKey reports whether key resembles a credential or session secret.
func SensitiveKey(key string) bool {
	key = strings.ToUpper(strings.TrimSpace(key))
	if notSecret[key] {
		return false
	}
	for _, hint := range Hints {
		if strings.Contains(key, hint) {
			return true
		}
	}
	return false
}
