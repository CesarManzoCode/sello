package conformance

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// writeModule records one module result in the export format of the suite.
func writeModule(t *testing.T, dir, module, id, result string) {
	t.Helper()
	data, _ := json.Marshal(map[string]any{"exportedVersion": "5.3.5",
		"testInfo": map[string]string{"testId": id, "testName": module, "result": result}, "results": []any{}})
	if err := os.WriteFile(filepath.Join(dir, "test-log-"+module+"-"+id+".json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReconcile(t *testing.T) {
	dir := t.TempDir()
	writeModule(t, dir, "oidcc-codereuse", "a1", "PASSED")
	writeModule(t, dir, "oidcc-response-type-missing", "a2", "FAILED")
	writeModule(t, dir, "oidcc-server", "a3", "FAILED") // no pair: ignored
	suite, err := ReadExport(dir)
	if err != nil {
		t.Fatal(err)
	}
	sello := map[string]string{"authcode.codigo-un-solo-uso": "PASA", "authcode.response-type-ausente": "PASA",
		"authcode.canje-valido": "PASA"}

	lines, code, err := Reconcile(suite, sello)
	want := []string{
		"COINCIDE oidcc-codereuse authcode.codigo-un-solo-uso",
		"DIFIERE oidcc-response-type-missing authcode.response-type-ausente suite=FAILED sello=PASA",
	}
	if err != nil || code != 1 || !reflect.DeepEqual(lines, want) {
		t.Fatalf("differ: lines %q code %d err %v", lines, code, err)
	}

	delete(suite, "oidcc-response-type-missing")
	lines, code, err = Reconcile(suite, sello)
	if err != nil || code != 0 || !reflect.DeepEqual(lines, want[:1]) {
		t.Fatalf("coincide: lines %q code %d err %v", lines, code, err)
	}

	if _, code, err := Reconcile(map[string]string{"oidcc-server": "PASSED", "oidcc-codereuse": "REVIEW"}, sello); err == nil || code != 2 {
		t.Fatalf("zero common: code %d err %v", code, err)
	}
}

func TestConfigBrowser(t *testing.T) {
	data, err := Config([2]Client{{ID: "c1", Secret: "s1"}, {ID: "c2", Secret: "s2"}})
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Client  Client `json:"client"`
		Browser []struct {
			Tasks []struct {
				Commands [][]any `json:"commands"`
			} `json:"tasks"`
		} `json:"browser"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Client.ID != "c1" || len(cfg.Browser) == 0 || len(cfg.Browser[0].Tasks) == 0 {
		t.Fatalf("config: %s", data)
	}
	want := [][]any{{"text", "name", "email", Email}, {"text", "name", "password", Password}, {"click", "class", "submit"}}
	if got := cfg.Browser[0].Tasks[0].Commands; !reflect.DeepEqual(got, want) {
		t.Fatalf("browser commands %v, want %v", got, want)
	}
}

func TestRunRecreatesSuite(t *testing.T) {
	dir := t.TempDir()
	// The fake docker records its arguments and fails, which ends Run.
	script := "#!/bin/sh\necho \"$@\" > " + dir + "/args\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("XDG_CACHE_HOME", dir)
	if err := Run(context.Background(), nil, dir, io.Discard); err == nil {
		t.Fatal("Run did not fail with docker failing")
	}
	args, err := os.ReadFile(filepath.Join(dir, "args"))
	if err != nil || !strings.HasSuffix(strings.TrimSpace(string(args)), "up -d --force-recreate") {
		t.Fatalf("docker args %q, %v", args, err)
	}
}
