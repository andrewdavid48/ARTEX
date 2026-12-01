package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/msfrpc"
	actool "github.com/Autumn-27/norma/tool"
)

// The metasploit tool drives the Metasploit service (service metasploit in docker-compose.yml)
// through its RPC. The server holds the RPC credentials; agent processes cannot
// log in to msfrpcd themselves (its password never reaches their environment).
//
// Every call is an ordinary tool call: the target gate checks its RHOSTS, and
// the intercept rules decide per module (db.MetasploitRules: scanners run,
// exploits/post/payloads and session commands ask, DoS/fuzzers/evasion are
// refused). Every module run is forced through ARTEX's SOCKS5 listener, which
// applies the egress policy and records each TCP connection; with
// record_http, through the recording HTTP proxy instead.

const (
	msfSocksProxy  = "socks5:127.0.0.1:1080"
	msfHTTPProxy   = "http:127.0.0.1:8788"
	msfMaxOutput   = 60 << 10
	msfRunDefault  = 300
	msfRunMax      = 1800
	msfIdleRounds  = 3
	msfPollEvery   = time.Second
	msfToolName    = "metasploit"
	msfDefaultUser = "msf"
)

var (
	msfModuleRe  = regexp.MustCompile(`^(auxiliary|exploit|post|payload|encoder|nop|evasion)/[a-z0-9_./-]{1,200}$`)
	msfOptionRe  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
	msfForbidden = map[string]bool{"PROXIES": true, "REVERSEALLOWPROXY": true}
)

// metasploitClientFromEnv reads the RPC settings (ARTEX_MSF_RPC_ADDR, _USER,
// _PASS) once and removes the password from the server's environment, so no
// child process of the server inherits it. nil when Metasploit is not set up.
func metasploitClientFromEnv() *msfrpc.Client {
	pass := os.Getenv("ARTEX_MSF_RPC_PASS")
	_ = os.Unsetenv("ARTEX_MSF_RPC_PASS")
	addr := strings.TrimSpace(os.Getenv("ARTEX_MSF_RPC_ADDR"))
	if pass == "" || addr == "" {
		return nil
	}
	user := strings.TrimSpace(os.Getenv("ARTEX_MSF_RPC_USER"))
	if user == "" {
		user = msfDefaultUser
	}
	log.Printf("[metasploit] RPC configured at %s: the metasploit tool is available", addr)
	return msfrpc.New(addr, user, pass)
}

// metasploitTools returns the metasploit tool when the RPC is configured.
func (s *Server) metasploitTools() []actool.CoreTool {
	if s.msf == nil {
		return nil
	}
	return []actool.CoreTool{s.toolMetasploit()}
}

// seedMetasploitTool binds the tool to the executing agents on first insert.
func (s *Server) seedMetasploitTool() {
	for _, t := range s.metasploitTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, json.RawMessage(`["worker","pentest"]`))
		// A row seeded with an earlier description gets the current one, unless
		// the operator edited it in the UI.
		for _, old := range msfToolDescriptionsBefore {
			if _, err := s.m.PG().Exec(`UPDATE tools SET description=$1, updated_at=now() WHERE key=$2 AND description=$3`,
				t.Description(), t.Name(), old); err != nil {
				log.Printf("[metasploit] update tool description: %v", err)
			}
		}
	}
}

// msfToolDescription is what agents read about the tool. It has to match the
// approval rules (db.MetasploitRules): an agent that believes a module is
// refused does not ask for it.
const msfToolDescription = "Run Metasploit through the platform. Actions: search (query) and info (module) read the module database; run executes a module (module, options such as RHOSTS/RPORT/TARGETURI) and returns the console output; sessions lists open sessions; session_cmd runs one command in a session (session_id, command); jobs lists background jobs; stop_job stops one (job_id). " +
	"RHOSTS must be approved targets or recorded assets. Every run goes through the platform's SOCKS5 proxy, which records each connection; set record_http=true for HTTP modules to send them through the recording HTTP proxy instead (full request/response evidence). " +
	"Approvals: read-only scanners and information gathering run directly. Denial-of-service modules are refused. Everything else (exploits, post-exploitation, payloads, fuzzers, evasion, auxiliary modules that act on a target, scanners that log in, write or execute, and session commands) waits for a human approval the first time for each target; the approval is remembered for that kind of module on that target for 7 days, so later runs go straight through. Needing an approval is not a reason to avoid a module: when it is the right tool for the test, run it and the operator decides. " +
	"Do not set Proxies yourself. Reverse payloads cannot reach the platform: prefer bind payloads or check modules."

// msfToolDescriptionsBefore are descriptions earlier versions seeded.
var msfToolDescriptionsBefore = []string{
	"Run Metasploit through the platform. Actions: search (query) and info (module) read the module database; run executes a module (module, options such as RHOSTS/RPORT/TARGETURI) and returns the console output; sessions lists open sessions; session_cmd runs one command in a session (session_id, command); jobs lists background jobs; stop_job stops one (job_id). " +
		"RHOSTS must be approved targets or recorded assets. Every run goes through the platform's SOCKS5 proxy, which records each connection; set record_http=true for HTTP modules to send them through the recording HTTP proxy instead (full request/response evidence). " +
		"Scanners and information gathering run directly; exploits, post-exploitation, payloads, target-changing auxiliary modules and session commands wait for a human approval; denial-of-service, fuzzer and evasion modules are refused. Do not set Proxies yourself. Reverse payloads cannot reach the platform: prefer bind payloads or check modules.",
}

type msfInput struct {
	Action         string            `json:"action"`
	Module         string            `json:"module"`
	Query          string            `json:"query"`
	Options        map[string]string `json:"options"`
	RecordHTTP     bool              `json:"record_http"`
	SessionID      int               `json:"session_id"`
	Command        string            `json:"command"`
	JobID          int               `json:"job_id"`
	TimeoutSeconds int               `json:"timeout_seconds"`
}

func (s *Server) toolMetasploit() actool.CoreTool {
	return wrTool(msfToolName, msfToolDescription,
		objSchema(map[string]any{
			"action":          map[string]any{"type": "string", "enum": []string{"search", "info", "run", "sessions", "session_cmd", "jobs", "stop_job"}, "description": "what to do"},
			"module":          map[string]any{"type": "string", "description": "module path for info/run, e.g. auxiliary/scanner/http/http_version or exploit/multi/http/..."},
			"query":           map[string]any{"type": "string", "description": "search terms for action=search, e.g. 'cve:2021-44228' or 'type:auxiliary name:smb'"},
			"options":         map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "module options for run, e.g. {\"RHOSTS\":\"api.example.com\",\"RPORT\":\"443\",\"SSL\":\"true\"}"},
			"record_http":     map[string]any{"type": "boolean", "description": "send this run through the recording HTTP proxy (HTTP modules only)"},
			"session_id":      map[string]any{"type": "integer", "description": "session for session_cmd"},
			"command":         map[string]any{"type": "string", "description": "command to run in the session (session_cmd)"},
			"job_id":          map[string]any{"type": "integer", "description": "job for stop_job"},
			"timeout_seconds": map[string]any{"type": "integer", "description": "how long a run may take, default 300, max 1800"},
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a msfInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			out, err := s.runMetasploit(ctx, a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(out)
		})
}

func (s *Server) runMetasploit(ctx context.Context, a msfInput) (map[string]any, error) {
	switch a.Action {
	case "search":
		q := strings.TrimSpace(a.Query)
		if q == "" || strings.ContainsAny(q, "\r\n") {
			return nil, fmt.Errorf("search needs a one-line query")
		}
		res, err := s.msf.Call(ctx, "module.search", q)
		if err != nil {
			return nil, err
		}
		return map[string]any{"modules": capList(res["modules"], 50)}, nil
	case "info":
		typ, name, err := splitModule(a.Module)
		if err != nil {
			return nil, err
		}
		return s.msf.Call(ctx, "module.info", typ, name)
	case "run":
		return s.msfRun(ctx, a)
	case "sessions":
		return s.msf.Call(ctx, "session.list")
	case "session_cmd":
		return s.msfSessionCmd(ctx, a)
	case "jobs":
		return s.msf.Call(ctx, "job.list")
	case "stop_job":
		if a.JobID < 0 {
			return nil, fmt.Errorf("stop_job needs a job_id")
		}
		return s.msf.Call(ctx, "job.stop", strconv.Itoa(a.JobID))
	}
	return nil, fmt.Errorf("unknown action %q", a.Action)
}

func splitModule(m string) (string, string, error) {
	m = strings.TrimSpace(m)
	if !msfModuleRe.MatchString(m) || strings.Contains(m, "..") {
		return "", "", fmt.Errorf("invalid module path %q", m)
	}
	typ, name, _ := strings.Cut(m, "/")
	return typ, name, nil
}

// msfRunCommands is the console script of a run: the module, its options in a
// stable order, the forced proxy, and the run command. Values may not contain
// line breaks, so a value cannot start another console command.
func msfRunCommands(a msfInput) ([]string, error) {
	typ, _, err := splitModule(a.Module)
	if err != nil {
		return nil, err
	}
	cmds := []string{"use " + strings.TrimSpace(a.Module)}
	keys := make([]string, 0, len(a.Options))
	for k := range a.Options {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := a.Options[k]
		switch {
		case !msfOptionRe.MatchString(k):
			return nil, fmt.Errorf("invalid option name %q", k)
		case msfForbidden[strings.ToUpper(k)]:
			return nil, fmt.Errorf("option %s is set by the platform", k)
		case strings.ContainsAny(v, "\r\n\x00") || len(v) > 1024:
			return nil, fmt.Errorf("option %s has an invalid value", k)
		}
		cmds = append(cmds, "set "+k+" "+v)
	}
	proxy := msfSocksProxy
	if a.RecordHTTP {
		proxy = msfHTTPProxy
	}
	cmds = append(cmds, "set Proxies "+proxy)
	switch typ {
	case "exploit":
		cmds = append(cmds, "exploit -z") // keep a session in the background
	case "auxiliary", "post":
		cmds = append(cmds, "run")
	default:
		return nil, fmt.Errorf("modules of type %s cannot be run directly", typ)
	}
	return cmds, nil
}

func (s *Server) msfRun(ctx context.Context, a msfInput) (map[string]any, error) {
	cmds, err := msfRunCommands(a)
	if err != nil {
		return nil, err
	}
	timeout := a.TimeoutSeconds
	if timeout <= 0 {
		timeout = msfRunDefault
	}
	if timeout > msfRunMax {
		timeout = msfRunMax
	}
	res, err := s.msf.Call(ctx, "console.create")
	if err != nil {
		return nil, err
	}
	id := fmt.Sprint(res["id"])
	defer func() { _, _ = s.msf.Call(context.Background(), "console.destroy", id) }()
	// The banner and prompt of a new console are not part of the run.
	for n := 0; n < 10; n++ {
		r, err := s.msf.Call(ctx, "console.read", id)
		if err != nil {
			return nil, err
		}
		if d, _ := r["data"].(string); d == "" {
			if busy, _ := r["busy"].(bool); !busy {
				break
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	if _, err := s.msf.Call(ctx, "console.write", id, strings.Join(cmds, "\n")+"\n"); err != nil {
		return nil, err
	}
	var out strings.Builder
	deadline := time.Now().Add(time.Duration(timeout) * time.Second)
	idle, timedOut := 0, false
	for {
		select {
		case <-ctx.Done():
			_, _ = s.msf.Call(context.Background(), "console.session_kill", id)
			return nil, ctx.Err()
		case <-time.After(msfPollEvery):
		}
		r, err := s.msf.Call(ctx, "console.read", id)
		if err != nil {
			return nil, err
		}
		d, _ := r["data"].(string)
		busy, _ := r["busy"].(bool)
		out.WriteString(d)
		if d == "" && !busy {
			if idle++; idle >= msfIdleRounds {
				break
			}
		} else {
			idle = 0
		}
		if time.Now().After(deadline) {
			timedOut = true
			_, _ = s.msf.Call(context.Background(), "console.session_kill", id)
			break
		}
	}
	text := out.String()
	truncated := false
	if len(text) > msfMaxOutput {
		text, truncated = text[len(text)-msfMaxOutput:], true
	}
	return map[string]any{"module": a.Module, "commands": cmds, "output": text, "truncated": truncated, "timed_out": timedOut}, nil
}

func (s *Server) msfSessionCmd(ctx context.Context, a msfInput) (map[string]any, error) {
	cmd := strings.TrimSpace(a.Command)
	if a.SessionID <= 0 || cmd == "" || strings.ContainsAny(cmd, "\r\n\x00") {
		return nil, fmt.Errorf("session_cmd needs a session_id and a one-line command")
	}
	list, err := s.msf.Call(ctx, "session.list")
	if err != nil {
		return nil, err
	}
	sid := strconv.Itoa(a.SessionID)
	sess, ok := list[sid].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("no open session %d", a.SessionID)
	}
	typ, _ := sess["type"].(string)
	var write, read string
	if typ == "meterpreter" {
		write, read = "session.meterpreter_run_single", "session.meterpreter_read"
	} else {
		write, read = "session.shell_write", "session.shell_read"
		cmd += "\n"
	}
	if _, err := s.msf.Call(ctx, write, sid, cmd); err != nil {
		return nil, err
	}
	var out strings.Builder
	for idle, n := 0, 0; idle < msfIdleRounds && n < 60; n++ {
		time.Sleep(msfPollEvery)
		r, err := s.msf.Call(ctx, read, sid)
		if err != nil {
			return nil, err
		}
		d, _ := r["data"].(string)
		if d == "" {
			idle++
			continue
		}
		idle = 0
		out.WriteString(d)
	}
	return map[string]any{"session_id": a.SessionID, "type": typ, "output": out.String()}, nil
}

func capList(v any, n int) any {
	if l, ok := v.([]any); ok && len(l) > n {
		return l[:n]
	}
	return v
}
