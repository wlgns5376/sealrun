package approve

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		in      string
		want    bool
		wantErr bool
	}{
		{"button returned:Allow, gave up:false", true, false},
		{"button returned:Allow, gave up:false\n", true, false},
		{"button returned:Deny, gave up:false", false, false},
		{"button returned:, gave up:true", false, false},
		{"button returned:Allow, gave up:true", false, false},
		{"", false, true},
		{"button returned:Maybe, gave up:false", false, true},
	}
	for _, tc := range tests {
		got, err := Parse(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("Parse(%q) err = %v, wantErr %v", tc.in, err, tc.wantErr)
		}
		if got != tc.want {
			t.Errorf("Parse(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestScript(t *testing.T) {
	s := Script([]string{"db/migrate", "db/password"}, `mysql -e "select \"x\""`, true)
	for _, want := range []string{
		`AI agent (--agent)`,
		`\n  db/migrate\n  db/password\n`,
		`mysql -e \"select \\\"x\\\"\"`,
		`buttons {"Deny", "Allow"} default button "Deny"`,
		`giving up after 60`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(Script([]string{"a"}, "true", false), "AI agent") {
		t.Error("non-agent script mentions agent")
	}
}

func TestAsk(t *testing.T) {
	if runtime.GOOS != "darwin" {
		if _, err := Default.Ask(context.Background(), []string{"a"}, "true", false); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("err = %v, want ErrUnsupported", err)
		}
		return
	}
	tests := []struct {
		name    string
		out     string
		err     error
		want    bool
		wantErr bool
	}{
		{"allow", "button returned:Allow, gave up:false", nil, true, false},
		{"deny", "button returned:Deny, gave up:false", nil, false, false},
		{"timeout", "button returned:, gave up:true", nil, false, false},
		{"cancel exit", "execution error: User canceled. (-128)", errors.New("exit status 1"), false, false},
		{"no gui", "execution error: No user interaction allowed. (-1713)", errors.New("exit status 1"), false, true},
		{"missing osascript", "", errors.New("exec: not found"), false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotScript string
			d := &Dialog{Run: func(_ context.Context, script string) (string, error) {
				gotScript = script
				return tc.out, tc.err
			}}
			got, err := d.Ask(context.Background(), []string{"db/migrate"}, "flyway migrate", true)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			if !strings.Contains(gotScript, "db/migrate") {
				t.Fatalf("script missing name: %s", gotScript)
			}
		})
	}
}
