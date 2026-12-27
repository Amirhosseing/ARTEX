package redact

import (
	"strings"
	"testing"
)

func TestToolInputAndOutputRedactCredentialFields(t *testing.T) {
	const secret = "s3cret-value"
	in := []byte(`{"domain":"x.test","username":"alice","password":"` + secret + `"}`)
	got := string(ToolInput("save_task_credential", in))
	if strings.Contains(got, secret) || !strings.Contains(got, `"password":"[REDACTED]"`) {
		t.Fatalf("redacted input = %s", got)
	}
	out := ToolOutput("list_task_credentials", `{"credentials":[{"username":"alice","password":"`+secret+`"}]}`)
	if strings.Contains(out, secret) || !strings.Contains(out, `"password":"[REDACTED]"`) {
		t.Fatalf("redacted output = %s", out)
	}
}

func TestWrappedCredentialToolRedaction(t *testing.T) {
	in := []byte(`{"tool_name":"save_task_credential","params":{"domain":"x.test","username":"alice","password":"s3cret-value"}}`)
	got := string(ToolInput("ExecuteExtraTool", in))
	if strings.Contains(got, "s3cret-value") || !strings.Contains(got, `"password":"[REDACTED]"`) {
		t.Fatalf("wrapped redacted input = %s", got)
	}
	if ToolName("ExecuteExtraTool", in) != "save_task_credential" {
		t.Fatalf("ToolName did not unwrap: %q", ToolName("ExecuteExtraTool", in))
	}
}

func TestExtractJSONPasswordsAndReplaceAll(t *testing.T) {
	raw := `{"username":"alice","password":"pa\"ss","nested":{"token":"tok-123"}}`
	secrets := ExtractJSONPasswords(raw)
	if len(secrets) < 2 {
		t.Fatalf("ExtractJSONPasswords = %v", secrets)
	}
	text := ReplaceAll("login failed for pa\"ss and tok-123", secrets)
	if strings.Contains(text, "pa\"ss") || strings.Contains(text, "tok-123") {
		t.Fatalf("ReplaceAll leaked secret: %s", text)
	}
}

func TestJSONSecretFieldsLeavesOrdinaryJSON(t *testing.T) {
	in := `{"username":"alice","note":"hello"}`
	if got := JSONSecretFields(in); got != in {
		t.Fatalf("ordinary JSON changed: %s", got)
	}
}
