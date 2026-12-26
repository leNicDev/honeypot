package shell

import "testing"

// TestPythonLibrary checks that each module that is written in Python can be
// parsed and loaded.
func TestPythonLibrary(t *testing.T) {
	for name := range pyLibrary {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if e := recover(); e != nil {
					t.Fatalf("%#v", e)
				}
			}()
			pyLibraryBody(name)
		})
	}
}
