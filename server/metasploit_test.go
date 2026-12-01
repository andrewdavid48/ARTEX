package server

import (
	"regexp"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestMsfRunCommands(t *testing.T) {
	cmds, err := msfRunCommands(msfInput{Module: "auxiliary/scanner/http/http_version",
		Options: map[string]string{"RPORT": "443", "RHOSTS": "api.example.com", "SSL": "true"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"use auxiliary/scanner/http/http_version", "set RHOSTS api.example.com", "set RPORT 443",
		"set SSL true", "set Proxies " + msfSocksProxy, "run"}
	if strings.Join(cmds, "|") != strings.Join(want, "|") {
		t.Errorf("commands = %q", cmds)
	}
	if cmds, _ := msfRunCommands(msfInput{Module: "auxiliary/scanner/http/title", RecordHTTP: true}); cmds[len(cmds)-2] != "set Proxies "+msfHTTPProxy {
		t.Errorf("record_http: %q", cmds)
	}
	if cmds, _ := msfRunCommands(msfInput{Module: "exploit/multi/http/x"}); cmds[len(cmds)-1] != "exploit -z" {
		t.Errorf("exploit: %q", cmds)
	}
	for name, in := range map[string]msfInput{
		"line break in a value":  {Module: "auxiliary/scanner/x", Options: map[string]string{"RHOSTS": "a\nsetg Proxies x"}},
		"proxy override":         {Module: "auxiliary/scanner/x", Options: map[string]string{"proxies": "socks5:1.2.3.4:1"}},
		"reverse proxy override": {Module: "exploit/x/y", Options: map[string]string{"ReverseAllowProxy": "true"}},
		"bad option name":        {Module: "auxiliary/scanner/x", Options: map[string]string{"A B": "1"}},
		"bad module":             {Module: "auxiliary/scanner/x\nversion"},
		"path traversal":         {Module: "auxiliary/../../x"},
		"payload run":            {Module: "payload/linux/x64/shell_reverse_tcp"},
		"console command":        {Module: "auxiliary/scanner/x; sessions -K"},
	} {
		if _, err := msfRunCommands(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMetasploitRules(t *testing.T) {
	action := func(input string) string {
		for _, r := range db.MetasploitRules {
			if regexp.MustCompile(r.Pattern).MatchString(input) {
				return r.Action
			}
		}
		return "allow"
	}
	for input, want := range map[string]string{
		`{"action":"run","module":"auxiliary/scanner/http/http_version"}`:                  "allow",
		`{"action":"run","module":"auxiliary/gather/dns_info"}`:                            "allow",
		`{"action":"run","module":"exploit/multi/http/struts2_rest_xstream"}`:              "ask",
		`{"action":"run","module":"post/linux/gather/enum_system"}`:                        "ask",
		`{"action":"run","module":"auxiliary/admin/http/x"}`:                               "ask",
		`{"action":"session_cmd","session_id":1,"command":"id"}`:                           "ask",
		`{"action":"run","module":"auxiliary/dos/http/slowloris"}`:                         "deny",
		`{"action":"run","module":"auxiliary/fuzzers/http/http_form_field"}`:               "ask",
		`{"action":"run","module":"evasion/windows/x"}`:                                    "ask",
		`{"action":"search","query":"exploit/ smb"}`:                                       "allow",
		`{"action":"run","module":"auxiliary/scanner/http/http_put"}`:                      "ask",
		`{"action":"run","module":"auxiliary/scanner/http/webdav_scanner"}`:                "ask",
		`{"action":"run","module":"auxiliary/scanner/ssh/ssh_login"}`:                      "ask",
		`{"action":"run","module":"auxiliary/scanner/mysql/mysql_writable_dirs"}`:          "ask",
		`{"action":"run","module":"auxiliary/scanner/http/graphql_introspection_scanner"}`: "allow",
		`{"action":"run","module":"auxiliary/scanner/portscan/tcp"}`:                       "allow",
	} {
		if got := action(input); got != want {
			t.Errorf("%s: %s, want %s", input, got, want)
		}
	}
}

// The description agents read must not claim a module class is refused when
// the rules only ask for it.
func TestMetasploitDescriptionMatchesRules(t *testing.T) {
	d := strings.ToLower(msfToolDescription)
	for _, r := range db.MetasploitRules {
		if r.Action == "ask" && strings.Contains(r.Name, "fuzzers") && strings.Contains(d, "fuzzer and evasion modules are refused") {
			t.Error("description says fuzzers are refused")
		}
	}
	for _, want := range []string{"denial-of-service modules are refused", "fuzzers", "evasion", "remembered", "7 days"} {
		if !strings.Contains(d, want) {
			t.Errorf("description lacks %q", want)
		}
	}
	if strings.Contains(d, "fuzzer and evasion modules are refused") {
		t.Error("description still says fuzzers and evasion are refused")
	}
}
