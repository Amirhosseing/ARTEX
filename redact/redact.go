// Package redact masks credential material before tool arguments, tool results,
// transcripts and audit/activity traces are persisted. It is dependency-free so
// the agent, intercept and db layers can use it without import cycles.
package redact

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Marker replaces a secret value in persisted traces.
const Marker = "[REDACTED]"

var (
	// secretJSONField matches a JSON string field whose name is a credential
	// field and replaces its string value. It works on raw text so it also
	// catches JSON embedded in an untrusted-output frame or a review prompt.
	secretJSONField = regexp.MustCompile(`(?i)("(?:password|passwd|pwd|passphrase|secret|client[_-]?secret|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|authorization|cookie)"\s*:\s*)"(?:[^"\\]|\\.)*"`)
	// credentialToolInput is the credential tools whose arguments/results can
	// carry a plaintext password.
)

func isCredentialTool(name string) bool {
	switch name {
	case "save_task_credential", "list_task_credentials":
		return true
	default:
		return false
	}
}

// InnerTool returns the wrapped tool name for an ExecuteExtraTool call and the
// inner params when the input is a valid wrapper, otherwise name and input.
func InnerTool(name string, input []byte) (string, []byte) {
	if name != "ExecuteExtraTool" {
		return name, input
	}
	var wrapper struct {
		ToolName string          `json:"tool_name"`
		Params   json.RawMessage `json:"params"`
	}
	if json.Unmarshal(input, &wrapper) != nil || wrapper.ToolName == "" || wrapper.ToolName == "ExecuteExtraTool" {
		return name, input
	}
	return wrapper.ToolName, wrapper.Params
}

// ToolName returns the effective tool name for a call, unwrapping
// ExecuteExtraTool.
func ToolName(name string, input []byte) string {
	inner, _ := InnerTool(name, input)
	return inner
}

// NeedsToolRedaction reports whether a tool call or result can carry plaintext
// credentials in its arguments or output.
func NeedsToolRedaction(name string) bool {
	switch name {
	case "save_task_credential", "list_task_credentials", "graph_overview":
		return true
	default:
		return false
	}
}

// JSONSecretFields replaces credential-like JSON string values in raw text.
func JSONSecretFields(text string) string {
	if text == "" || !strings.ContainsAny(text, "\"") {
		return text
	}
	return secretJSONField.ReplaceAllString(text, `${1}"`+Marker+`"`)
}

// ToolInput masks credential fields in a tool-use argument payload. It applies
// to every tool (a password field in any tool's JSON arguments is a secret) and
// additionally masks a credential tool's whole payload when it is not valid
// JSON with recognizable fields.
func ToolInput(name string, input []byte) []byte {
	if len(input) == 0 {
		return input
	}
	inner, innerInput := InnerTool(name, input)
	if name == "ExecuteExtraTool" && inner != name {
		redacted := ToolInput(inner, innerInput)
		if string(redacted) == string(innerInput) {
			return input
		}
		var wrapper map[string]json.RawMessage
		if json.Unmarshal(input, &wrapper) != nil {
			return []byte(JSONSecretFields(string(input)))
		}
		wrapper["params"] = redacted
		if raw, err := json.Marshal(wrapper); err == nil {
			return raw
		}
	}
	clean := JSONSecretFields(string(input))
	if clean != string(input) {
		return []byte(clean)
	}
	if isCredentialTool(inner) {
		// Fail closed: a credential tool whose arguments could not be parsed as
		// JSON with known fields must not persist raw arguments.
		if !json.Valid(input) {
			return []byte(Marker)
		}
	}
	return input
}

// ToolOutput masks credential fields in a tool-result payload.
func ToolOutput(name, output string) string {
	if output == "" {
		return output
	}
	return JSONSecretFields(output)
}

// ReplaceAll masks every exact occurrence of the supplied secrets. Short values
// are ignored only when they are empty; callers pass real credential values.
func ReplaceAll(text string, secrets []string) string {
	if text == "" || len(secrets) == 0 {
		return text
	}
	// Longest first so a password that is a prefix of another is replaced whole.
	ordered := append([]string(nil), secrets...)
	for i := 1; i < len(ordered); i++ {
		for j := i; j > 0 && len(ordered[j]) > len(ordered[j-1]); j-- {
			ordered[j], ordered[j-1] = ordered[j-1], ordered[j]
		}
	}
	for _, secret := range ordered {
		if secret == "" {
			continue
		}
		text = strings.ReplaceAll(text, secret, Marker)
	}
	return text
}

// ActivityToolName returns the effective tool name of an activity row,
// including the inner_tool metadata on an ExecuteExtraTool row.
func ActivityToolName(tool string, metadata []byte) string {
	if tool != "ExecuteExtraTool" || len(metadata) == 0 {
		return tool
	}
	var meta struct {
		InnerTool string `json:"inner_tool"`
	}
	if json.Unmarshal(metadata, &meta) == nil && meta.InnerTool != "" {
		return meta.InnerTool
	}
	return tool
}

// ExtractJSONPasswords returns every password-like value from raw JSON text.
// It is used to scrub a password the model echoes into later text or activity.
func ExtractJSONPasswords(raw string) []string {
	if raw == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				lk := strings.ToLower(k)
				if lk == "password" || lk == "passwd" || lk == "pwd" || lk == "passphrase" || strings.HasSuffix(lk, "_password") || strings.HasSuffix(lk, "_secret") || lk == "secret" || lk == "token" || strings.HasSuffix(lk, "_token") {
					if s, ok := val.(string); ok {
						add(s)
					}
				}
				walk(val)
			}
		case []any:
			for _, val := range x {
				walk(val)
			}
		}
	}
	var value any
	if json.Unmarshal([]byte(raw), &value) == nil {
		walk(value)
	}
	// The raw text may be framed or prose around JSON. Also pull quoted
	// password fields with a JSON-tolerant regex and unquote them.
	for _, m := range regexp.MustCompile(`(?i)"(?:password|passwd|pwd|passphrase|secret|token)"\s*:\s*"((?:[^"\\]|\\.)*)"`).FindAllStringSubmatch(raw, -1) {
		var s string
		if json.Unmarshal([]byte(`"`+m[1]+`"`), &s) == nil {
			add(s)
		}
	}
	return out
}
