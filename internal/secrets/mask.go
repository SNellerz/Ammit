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

// HasCredential reports whether text holds a literal credential: a password in
// a URL, a password-like assignment, or an Authorization header. It is stricter
// than MaskText because its result is reported as a finding.
func HasCredential(text string) bool {
	for _, match := range urlPattern.FindAllString(text, -1) {
		masked := maskURL(match)
		if masked == match {
			continue
		}
		userinfo := strings.TrimPrefix(match, match[:strings.Index(match, "://")+3])
		userinfo = userinfo[:strings.LastIndex(userinfo, "@")]
		if _, password, found := strings.Cut(userinfo, ":"); found && literalValue(password) {
			return true
		}
	}
	for _, match := range assignmentPattern.FindAllString(text, -1) {
		name, value, _ := strings.Cut(match, "=")
		if credentialName(name) && literalValue(value) {
			return true
		}
	}
	for _, parts := range flagValuePattern.FindAllStringSubmatch(text, -1) {
		if credentialName(parts[2]) && literalValue(parts[4]) {
			return true
		}
	}
	for _, match := range authorizationPattern.FindAllString(text, -1) {
		_, value, _ := strings.Cut(match, ":")
		fields := strings.Fields(value)
		if len(fields) > 0 && literalValue(fields[len(fields)-1]) {
			return true
		}
	}
	return false
}

// HasCredentialArgs applies HasCredential to a command line and also detects a
// password-like flag followed by a literal value.
func HasCredentialArgs(args []string) bool {
	for i, arg := range args {
		if HasCredential(arg) {
			return true
		}
		if i+1 < len(args) && strings.HasPrefix(arg, "-") && !strings.ContainsAny(arg, "= \t") &&
			credentialName(arg) && !strings.HasPrefix(args[i+1], "-") && literalValue(args[i+1]) {
			return true
		}
	}
	return false
}

// credentialName excludes names that point at a credential, such as
// --password-file, rather than carrying one.
func credentialName(name string) bool {
	name = strings.ToUpper(strings.TrimSpace(name))
	for _, suffix := range []string{"FILE", "PATH", "DIR", "URL", "URI", "TTL", "NAME", "STDIN", "TYPE"} {
		if strings.HasSuffix(name, suffix) {
			return false
		}
	}
	for _, hint := range []string{"PASSWORD", "PASSWD", "PWD", "SECRET", "TOKEN", "APIKEY", "API_KEY", "API-KEY", "ACCESS_KEY", "ACCESS-KEY"} {
		if strings.Contains(name, hint) {
			return true
		}
	}
	return false
}

// literalValue rejects empty values, variable references, file paths and
// values that are already masked.
func literalValue(value string) bool {
	value = strings.Trim(strings.TrimSpace(value), `"'`)
	switch {
	case value == "", strings.HasPrefix(value, "$"), strings.HasPrefix(value, "/"),
		strings.HasPrefix(value, "<"), strings.HasPrefix(value, "{{"), strings.Contains(value, Marker),
		strings.EqualFold(value, "true"), strings.EqualFold(value, "false"):
		return false
	default:
		return true
	}
}
