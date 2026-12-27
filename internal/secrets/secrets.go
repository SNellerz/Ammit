// Package secrets contains dependency-free heuristics shared by command output
// and security rules.
package secrets

import "strings"

// Hints are substrings that commonly identify sensitive environment keys.
var Hints = []string{"SECRET", "PASSWORD", "TOKEN", "KEY", "CREDENTIAL", "PASSWD", "PWD", "PRIVATE", "AUTH", "SESSION", "COOKIE", "DSN", "DATABASE_URL", "CONNECTION_STRING"}

// SensitiveKey reports whether key resembles a credential or session secret.
func SensitiveKey(key string) bool {
	key = strings.ToUpper(strings.TrimSpace(key))
	for _, hint := range Hints {
		if strings.Contains(key, hint) {
			return true
		}
	}
	return false
}
