package db

import (
	"encoding/json"
	"slices"
	"testing"
)

// A fresh install records the mainagent grant and the completion flag together;
// once the flag is set, an operator's later unbind survives restarts.
func TestSeedToolsWithAgentBindingAndSetting(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	const (
		flag = "test_tool_binding_flag_v1"
		keyA = "test_tool_binding_a"
		keyB = "test_tool_binding_b"
		keyC = "test_tool_binding_c"
	)
	t.Cleanup(func() {
		for _, k := range []string{keyA, keyB, keyC} {
			_, _ = d.Exec(`DELETE FROM tools WHERE key=$1`, k)
		}
		_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, flag)
	})
	for _, k := range []string{keyA, keyB, keyC} {
		if _, err := d.Exec(`DELETE FROM tools WHERE key=$1`, k); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, flag); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO tools(key, system, description, schema, agents, enabled)
VALUES ($1, true, 'operator description', '{"type":"object"}'::jsonb, '["worker"]'::jsonb, false)`, keyA); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO tools(key, system, description, schema, agents, enabled)
VALUES ($1, true, 'already bound', '{}'::jsonb, '["mainagent","worker"]'::jsonb, true)`, keyC); err != nil {
		t.Fatal(err)
	}
	seeds := []ToolSeedRow{
		{Key: keyA, Description: "code default A", Schema: json.RawMessage(`{"type":"object"}`), Agents: json.RawMessage(`["mainagent","worker"]`)},
		{Key: keyB, Description: "code default B", Schema: json.RawMessage(`{"type":"object"}`), Agents: json.RawMessage(`["mainagent","worker","pentest"]`)},
		{Key: keyC, Description: "code default C", Schema: json.RawMessage(`{}`), Agents: json.RawMessage(`["mainagent"]`)},
	}
	if err := d.SeedToolsWithAgentBindingAndSetting(seeds, "mainagent", flag, "true"); err != nil {
		t.Fatal(err)
	}
	if v, _, _ := d.GetSetting(flag); v != "true" {
		t.Fatalf("%s = %q, want true", flag, v)
	}
	readAgents := func(k string) []string {
		t.Helper()
		row, err := d.GetTool(k)
		if err != nil || row == nil {
			t.Fatalf("get %s: %v", k, err)
		}
		return row.Agents
	}
	if got := readAgents(keyA); !slices.Contains(got, "mainagent") || !slices.Contains(got, "worker") {
		t.Fatalf("%s agents = %v, want mainagent+worker", keyA, got)
	}
	rowA, _ := d.GetTool(keyA)
	if rowA.Description != "operator description" || rowA.Enabled {
		t.Fatalf("existing row was overwritten: %+v", rowA)
	}
	if got := readAgents(keyB); !slices.Equal(got, []string{"mainagent", "worker", "pentest"}) {
		t.Fatalf("%s agents = %v, want seeded default bindings", keyB, got)
	}
	if got := readAgents(keyC); len(got) != 2 || got[0] != "mainagent" || got[1] != "worker" {
		t.Fatalf("%s agents = %v, want no duplicate mainagent", keyC, got)
	}

	// Operator unbinds mainagent; a later startup must keep that choice.
	if _, err := d.Exec(`UPDATE tools SET agents = agents - 'mainagent' WHERE key=$1`, keyA); err != nil {
		t.Fatal(err)
	}
	if err := d.SeedToolsWithAgentBindingAndSetting(seeds, "mainagent", flag, "true"); err != nil {
		t.Fatal(err)
	}
	if got := readAgents(keyA); slices.Contains(got, "mainagent") {
		t.Fatalf("second seed restored operator-unbound mainagent: %v", got)
	}

	// A missing row is still inserted from code defaults.
	if _, err := d.Exec(`DELETE FROM tools WHERE key=$1`, keyB); err != nil {
		t.Fatal(err)
	}
	if err := d.SeedToolsWithAgentBindingAndSetting(seeds, "mainagent", flag, "true"); err != nil {
		t.Fatal(err)
	}
	if got := readAgents(keyB); !slices.Contains(got, "mainagent") {
		t.Fatalf("missing row reinserted without default bindings: %v", got)
	}
}

// If any seed fails, the binding changes and the completion flag roll back
// together so a retry cannot leave grants unrecorded.
func TestSeedToolsWithAgentBindingAndSettingRollsBack(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	const (
		flag = "test_tool_binding_rollback_flag_v1"
		keyA = "test_tool_binding_rollback_a"
		keyB = "test_tool_binding_rollback_b"
	)
	t.Cleanup(func() {
		for _, k := range []string{keyA, keyB} {
			_, _ = d.Exec(`DELETE FROM tools WHERE key=$1`, k)
		}
		_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, flag)
	})
	for _, k := range []string{keyA, keyB} {
		if _, err := d.Exec(`DELETE FROM tools WHERE key=$1`, k); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, flag); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO tools(key, system, description, schema, agents, enabled)
VALUES ($1, true, 'existing', '{}'::jsonb, '["worker"]'::jsonb, true)`, keyA); err != nil {
		t.Fatal(err)
	}
	seeds := []ToolSeedRow{
		{Key: keyA, Description: "A", Schema: json.RawMessage(`{}`), Agents: json.RawMessage(`["mainagent","worker"]`)},
		{Key: keyB, Description: "B", Schema: json.RawMessage(`{`), Agents: json.RawMessage(`["mainagent"]`)},
	}
	if err := d.SeedToolsWithAgentBindingAndSetting(seeds, "mainagent", flag, "true"); err == nil {
		t.Fatal("expected invalid schema to fail the seed transaction")
	}
	row, err := d.GetTool(keyA)
	if err != nil || row == nil {
		t.Fatalf("get %s: %v", keyA, err)
	}
	if slices.Contains(row.Agents, "mainagent") {
		t.Fatalf("first binding survived failed transaction: %v", row.Agents)
	}
	if v, ok, err := d.GetSetting(flag); err != nil || ok || v != "" {
		t.Fatalf("flag = %q ok=%v err=%v, want unset", v, ok, err)
	}
	if rowB, err := d.GetTool(keyB); err != nil || rowB != nil {
		t.Fatalf("failed seed inserted %s: %+v %v", keyB, rowB, err)
	}
}
