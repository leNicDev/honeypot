package shell

import (
	"os/user"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

// The library that expands ~name would ask the real system for users that it
// is not told about, which can take a request over the network and shows
// attackers who has an account there.
func TestRealUsersStayHidden(t *testing.T) {
	t.Parallel()
	names := []string{"nosuchuser", "Administrator", "SYSTEM", "a.b", "x-1"}
	if u, err := user.Current(); err == nil {
		names = append(names, u.Username[strings.LastIndexByte(u.Username, '\\')+1:])
	}
	for _, name := range names {
		if !syntax.ValidName(strings.NewReplacer(".", "", "-", "").Replace(name)) {
			continue
		}
		s := newSession("root")
		if u, ok := s.machine.findUser(name); ok {
			if out, _ := run(t, s, "echo ~"+name, ""); out != u.Home+"\n" {
				t.Errorf("~%s is %q", name, out)
			}
			continue
		}
		literal := "~" + name
		for command, want := range map[string]string{
			"echo " + literal + " " + literal + "/x":                                        literal + " " + literal + "/x\n",
			"a=" + literal + "; b=(" + literal + "); echo $a ${b[0]} ${c:-" + literal + "}": strings.Repeat(literal+" ", 2) + literal + "\n",
			"PATH=/bin:" + literal + "; echo $PATH":                                         "/bin:" + literal + "\n",
			"for i in " + literal + "; do echo $i; done; cat <<< " + literal:                literal + "\n" + literal + "\n",
			"case " + literal + " in '" + literal + "') echo same;; esac":                   "same\n",
			"sh -c 'echo " + literal + "'":                                                  literal + "\n",
			"useradd -M -d /made/up " + strings.ToLower("q"+name) + "; echo " + literal:     literal + "\n",
		} {
			if strings.HasPrefix(command, "useradd") && strings.Contains(name, ".") {
				continue
			}
			if out, _ := run(t, s, command, ""); out != want {
				t.Errorf("%s: %q\nwant %q", command, out, want)
			}
		}
		sh := s.newShell(t.Context(), strings.NewReader(""), nil, nil, nil, nil)
		if v := (environ{sh}).Get("HOME " + name); !v.IsSet() {
			t.Errorf("the library asks the real system for %s", name)
		}
	}
}
