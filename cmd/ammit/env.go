package main

import (
	"os"
	"strings"

	"github.com/SNellerz/Ammit/internal/secrets"
)

// maskedMarker replaces secret values in environment output.
const maskedMarker = secrets.Marker

// maskSecret returns KEY=VALUE with the value replaced by maskedMarker when the
// key looks sensitive, and with credentials embedded in other values (such as
// URL user info) masked. Behaviour is tunable via environment variables:
//
//	AMMIT_MASK_ENV=strict   mask every value unless allow-listed
//	AMMIT_ENV_MASK=A,B      always mask these keys
//	AMMIT_ENV_UNMASK=C,D    never mask these keys
//
// Legacy CDEBUG_* names are honoured as fallbacks.
func maskSecret(env string) string {
	i := strings.Index(env, "=")
	if i < 0 {
		return env
	}
	key, val := env[:i], env[i+1:]
	if unmaskedEnv(key) {
		return env
	}
	if shouldMaskEnv(key, val) {
		return key + "=" + maskedMarker
	}
	return key + "=" + secrets.MaskText(val)
}

func unmaskedEnv(key string) bool {
	return csvSet(envOr("AMMIT_ENV_UNMASK", "CDEBUG_ENV_UNMASK"))[strings.ToUpper(strings.TrimSpace(key))]
}

func shouldMaskEnv(key, val string) bool {
	if val == "" {
		return false
	}
	up := strings.ToUpper(strings.TrimSpace(key))
	if up == "" {
		return false
	}

	if strings.EqualFold(strings.TrimSpace(envOr("AMMIT_MASK_ENV", "CDEBUG_MASK_ENV")), "strict") {
		return true
	}

	deny := csvSet(envOr("AMMIT_ENV_MASK", "CDEBUG_ENV_MASK"))
	if deny[up] {
		return true
	}

	return secrets.SensitiveKey(up)
}

func csvSet(raw string) map[string]bool {
	set := map[string]bool{}
	for _, item := range strings.Split(raw, ",") {
		item = strings.ToUpper(strings.TrimSpace(item))
		if item != "" {
			set[item] = true
		}
	}
	return set
}

func envOr(primary, legacy string) string {
	if v := strings.TrimSpace(os.Getenv(primary)); v != "" {
		return v
	}
	return os.Getenv(legacy)
}
