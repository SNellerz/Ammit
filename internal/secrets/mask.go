package secrets

import (
	"regexp"
	"strings"
)

// Marker replaces secret values in output.
const Marker = "******(masked)"

var (
	urlPattern           = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)([^\s"']+)`)
	assignmentPattern    = regexp.MustCompile(`([A-Za-z0-9_.-]+)=("[^"]*"|'[^']*'|[^\s;&"']+)`)
	flagValuePattern     = regexp.MustCompile(`(^|\s)(--?[A-Za-z0-9_.-]+)([ \t]+)("[^"]*"|'[^']*'|[^\s"'-][^\s"']*)`)
	authorizationPattern = regexp.MustCompile(`(?i)(authorization:\s*)[^"'\r\n]+`)
)

// MaskText hides credentials embedded in free text such as an environment
// value or a command argument: URL user info, secret-looking assignments and
// flags, and Authorization headers. It is a heuristic, not a guarantee.
func MaskText(text string) string {
	text = urlPattern.ReplaceAllStringFunc(text, maskURL)
	text = assignmentPattern.ReplaceAllStringFunc(text, func(match string) string {
		name, value, _ := strings.Cut(match, "=")
		if !sensitiveArgument(name) || strings.HasPrefix(value, Marker) {
			return match
		}
		return name + "=" + Marker
	})
	text = flagValuePattern.ReplaceAllStringFunc(text, func(match string) string {
		parts := flagValuePattern.FindStringSubmatch(match)
		if !sensitiveArgument(parts[2]) {
			return match
		}
		return parts[1] + parts[2] + parts[3] + Marker
	})
	return authorizationPattern.ReplaceAllString(text, "${1}"+Marker)
}

// MaskArgs applies MaskText to a command line and also hides the argument that
// follows a secret-looking flag, as in {"--password", "value"}.
func MaskArgs(args []string) []string {
	out := make([]string, len(args))
	maskNext := false
	for i, arg := range args {
		if maskNext && !strings.HasPrefix(arg, "-") {
			out[i] = Marker
			maskNext = false
			continue
		}
		out[i] = MaskText(arg)
		maskNext = strings.HasPrefix(arg, "-") && !strings.ContainsAny(arg, "= \t") && sensitiveArgument(arg)
	}
	return out
}

func sensitiveArgument(name string) bool {
	return SensitiveKey(name) || strings.Contains(strings.ToUpper(name), "PASS")
}

func maskURL(match string) string {
	parts := urlPattern.FindStringSubmatch(match)
	scheme, rest := parts[1], parts[2]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority := rest[:end]
	at := strings.LastIndex(authority, "@")
	if at < 0 && !strings.HasPrefix(authority, "[") {
		// A password holding an unencoded "/", "?" or "#" ends the authority
		// early, leaving what looks like a non-numeric port.
		if colon := strings.LastIndex(authority, ":"); colon >= 0 && strings.Trim(authority[colon+1:], "0123456789") != "" {
			at = strings.LastIndex(rest, "@")
		}
	}
	if at < 0 {
		return match
	}
	return scheme + Marker + rest[at:]
}
