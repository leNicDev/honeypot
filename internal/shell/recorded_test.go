package shell

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// realCommand is a command line with what a real Ubuntu 24.04 has printed.
type realCommand struct {
	Command string `json:"command"`
	Output  string `json:"output"`
	Status  int    `json:"status"`
}

const recordedFile = "testdata/recorded.json"

// shadowDay is when a password was changed, which is today for a new user.
var shadowDay = regexp.MustCompile(`:20\d{3}:0:99999:7:`)

func replayReal(command string) (string, int) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var out, errOut bytes.Buffer
	status, _ := newSession("root").Exec(ctx, command, strings.NewReader(""), &out, &errOut, nil, nil)
	if errOut.Len() > 0 {
		return out.String() + "--stderr\n" + errOut.String(), status
	}
	return out.String(), status
}

// TestAgainstRealUbuntu runs command lines whose real output is known. To add
// some, set RECORDINGS to a directory with .ref files, lists of [command,
// [output, status]]: those that work here are kept.
func TestAgainstRealUbuntu(t *testing.T) {
	if dir := os.Getenv("RECORDINGS"); dir != "" {
		collect(t, dir)
		return
	}
	t.Parallel()
	data, err := os.ReadFile(recordedFile)
	if err != nil {
		t.Fatal(err)
	}
	var list []realCommand
	if err := json.Unmarshal(data, &list); err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			today := ":" + itoa(int(time.Now().Unix()/86400)) + ":0:99999:7:"
			r.Output = shadowDay.ReplaceAllString(r.Output, today)
			if got, status := replayReal(r.Command); got != r.Output || status != r.Status {
				t.Errorf("$ %s\ngot  %d %q\nwant %d %q", r.Command, status, got, r.Status, r.Output)
			}
		})
	}
}

func collect(t *testing.T, dir string) {
	files, _ := filepath.Glob(filepath.Join(dir, "*.ref"))
	var list []realCommand
	seen := map[string]bool{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var cases [][2]any
		if err := json.Unmarshal(data, &cases); err != nil {
			t.Fatal(err)
		}
		kept := 0
		for _, c := range cases {
			command, _ := c[0].(string)
			result, _ := c[1].([]any)
			output, _ := result[0].(string)
			status, _ := result[1].(float64)
			if seen[command] || len(output) > 6000 || strings.Contains(command, "tr 0-9 N") { // depends on the length of a process number
				continue
			}
			works := true
			for range 2 {
				got, exit := replayReal(command)
				works = works && got == output && exit == int(status)
			}
			if works {
				kept++
				seen[command] = true
				list = append(list, realCommand{command, output, int(status)})
			}
		}
		t.Logf("%s: %d of %d", filepath.Base(file), kept, len(cases))
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", " ")
	_ = e.Encode(list)
	if err := os.WriteFile(recordedFile, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}
