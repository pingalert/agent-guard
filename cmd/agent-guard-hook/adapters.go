package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// adapter turns one agent's hook event into an action and the verdict into that agent's answer.
type adapter interface {
	// parse returns the action, or governed=false for an event this hook does not decide.
	parse(raw []byte) (a action, governed bool, err error)
	// respond writes the answer and returns the exit code.
	respond(v verdict, stdout, stderr io.Writer) int
}

func newAdapter(name string) adapter {
	switch name {
	case "claude-code":
		return &claudeCode{}
	case "cursor":
		return &cursor{}
	case "generic":
		return &generic{}
	}
	return nil
}

// explain is the one-paragraph answer an agent (and its user) reads for a blocked action.
func explain(v verdict) string {
	var b strings.Builder
	switch v.Decision {
	case decisionSteer:
		b.WriteString("Blocked by policy, which steers this action to an approved alternative")
		if v.Reason != "" {
			b.WriteString(": " + v.Reason)
		}
		b.WriteString(".")
		if v.Alternative != nil && v.Alternative.Tool != "" {
			b.WriteString(" Use " + v.Alternative.Tool)
			if len(v.Alternative.Args) > 0 {
				b.WriteString(" with arguments " + string(v.Alternative.Args))
			}
			b.WriteString(" instead.")
		}
	case decisionApproval:
		b.WriteString("Blocked: " + v.Reason + " before it runs. No approval has been filed, and an approval cannot" +
			" release this action yet; ask an approver to change the policy or the risk inputs.")
		if v.ApprovalURL != "" {
			b.WriteString(" Approvals inbox: " + v.ApprovalURL)
		}
	default:
		b.WriteString("Blocked: " + v.Reason + ".")
	}
	if v.RequestID != "" {
		b.WriteString(" (request " + v.RequestID + ")")
	}
	return b.String()
}

func stringField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

// claudeCode is Claude Code's PreToolUse command hook: the event on stdin carries tool_name and
// tool_input. Exit 0 lets the tool run under Claude Code's own permission rules; exit 2 blocks it
// and Claude Code shows stderr to the model.
type claudeCode struct{}

// claudeCodeReadOnly are the tools let through without a request: they read the workspace or the
// agent's own state and change nothing. Every other tool name, known or not, is asked about: the
// hook's matcher narrows what reaches agent-guard-hook but is never the boundary.
var claudeCodeReadOnly = map[string]bool{"Read": true, "Glob": true, "Grep": true, "LS": true, "NotebookRead": true, "TodoWrite": true, "BashOutput": true}

func (claudeCode) parse(raw []byte) (action, bool, error) {
	var ev struct {
		HookEventName  string         `json:"hook_event_name"`
		SessionID      string         `json:"session_id"`
		ToolName       string         `json:"tool_name"`
		ToolInput      map[string]any `json:"tool_input"`
		TranscriptPath string         `json:"transcript_path"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		return action{}, false, errors.New("the event is not a JSON object")
	}
	if ev.HookEventName == "SessionEnd" {
		return action{End: true, Session: ev.SessionID}, false, nil // the session's run is ended
	}
	if ev.HookEventName != "" && ev.HookEventName != "PreToolUse" {
		return action{}, false, nil
	}
	if ev.ToolName == "" || ev.ToolInput == nil {
		return action{}, false, errors.New("the event has no tool_name or tool_input")
	}
	need := func(kind, key string) (action, bool, error) {
		target := stringField(ev.ToolInput, key)
		if target == "" {
			return action{}, false, fmt.Errorf("tool_input.%s is missing for %s", key, ev.ToolName)
		}
		return action{Kind: kind, Target: target, Session: ev.SessionID, Segments: transcriptSegments(ev.TranscriptPath)}, true, nil
	}
	switch {
	case ev.ToolName == "Bash":
		return need(kindShell, "command")
	case ev.ToolName == "Edit" || ev.ToolName == "Write" || ev.ToolName == "MultiEdit":
		return need(kindEdit, "file_path")
	case ev.ToolName == "NotebookEdit":
		return need(kindEdit, "notebook_path")
	case ev.ToolName == "WebFetch":
		return need(kindFetch, "url")
	case claudeCodeReadOnly[ev.ToolName]:
		return action{}, false, nil
	}
	// mcp__<server>__<tool>, WebSearch, Task, Skill, any future tool: exec with the raw input.
	return action{Kind: kindExec, Target: ev.ToolName, Args: ev.ToolInput, Session: ev.SessionID, Segments: transcriptSegments(ev.TranscriptPath)}, true, nil
}

const (
	maxTranscriptBytes    = 2 << 20
	maxToolOutputSegments = 8
	maxSegmentBytes       = 16 << 10
)

// transcriptSegments keeps a 2 MiB tail window, the latest human message and at most
// 8 tool outputs, each bounded to a 16 KiB UTF-8 prefix. The transcript is read, never written or logged.
func transcriptSegments(path string) []segment {
	if path == "" || !filepath.IsAbs(path) || strings.ContainsRune(path, '\x00') {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	// The read is confined to the transcript's own directory, so a symlink pointing elsewhere is refused.
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil
	}
	defer f.Close()
	tail := info.Size() > maxTranscriptBytes
	if tail {
		if _, err := f.Seek(info.Size()-maxTranscriptBytes, io.SeekStart); err != nil {
			return nil
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxTranscriptBytes))
	if err != nil {
		return nil
	}
	if tail {
		cut := bytes.IndexByte(raw, '\n')
		if cut < 0 {
			return nil
		}
		raw = raw[cut+1:]
	}
	var human string
	var outputs []segment
	add := func(origin, text string) {
		if strings.TrimSpace(text) == "" {
			return
		}
		if len(text) > maxSegmentBytes {
			end := maxSegmentBytes
			for !utf8.RuneStart(text[end]) {
				end--
			}
			text = text[:end]
		}
		if strings.TrimSpace(text) == "" {
			return
		}
		if origin == "user" {
			human = text
			return
		}
		outputs = append(outputs, segment{Origin: origin, Text: text})
		if len(outputs) > maxToolOutputSegments {
			outputs = outputs[len(outputs)-maxToolOutputSegments:]
		}
	}
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		var entry struct {
			Type    string `json:"type"`
			IsMeta  bool   `json:"isMeta"`
			Message struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
			} `json:"message"`
		}
		if json.Unmarshal(line, &entry) != nil || entry.Type != "user" || entry.IsMeta || entry.Message.Role != "user" {
			continue
		}
		add("user", transcriptText(entry.Message.Content))
		if blocks, ok := entry.Message.Content.([]any); ok {
			for _, value := range blocks {
				block, _ := value.(map[string]any)
				if stringField(block, "type") == "tool_result" {
					add("tool_output", transcriptText(block["content"]))
				}
			}
		}
	}
	if human != "" {
		return append([]segment{{Origin: "user", Text: human}}, outputs...)
	}
	return outputs
}

// transcriptText extracts only text blocks; tool results are handled separately.
func transcriptText(content any) string {
	if text, ok := content.(string); ok {
		return text
	}
	var texts []string
	if blocks, ok := content.([]any); ok {
		for _, value := range blocks {
			block, _ := value.(map[string]any)
			if stringField(block, "type") == "text" {
				texts = append(texts, stringField(block, "text"))
			}
		}
	}
	return strings.Join(texts, "\n")
}

func (claudeCode) respond(v verdict, stdout, stderr io.Writer) int {
	if v.Decision == decisionAllow {
		if v.Warning != "" { // the JSON form's systemMessage is shown to the user
			_ = json.NewEncoder(stdout).Encode(map[string]string{"systemMessage": v.Warning})
		}
		return 0
	}
	fmt.Fprintln(stderr, "agent-guard-hook: "+explain(v))
	return 2
}

// cursor is Cursor's hooks file contract, version 1 (.cursor/hooks.json, Cursor 1.7): the event
// on stdin carries hook_event_name; beforeShellExecution (command) and beforeMCPExecution
// (tool_name, tool_input) are decided, and the answer is {"permission": "allow"|"deny",
// "userMessage", "agentMessage"} on stdout with exit 0.
type cursor struct{ event string }

func (c *cursor) parse(raw []byte) (action, bool, error) {
	var ev struct {
		HookEventName  string          `json:"hook_event_name"`
		ConversationID string          `json:"conversation_id"`
		Command        string          `json:"command"`
		ToolName       string          `json:"tool_name"`
		ToolInput      json.RawMessage `json:"tool_input"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		return action{}, false, errors.New("the event is not a JSON object")
	}
	c.event = ev.HookEventName
	switch ev.HookEventName {
	case "beforeShellExecution":
		if ev.Command == "" {
			return action{}, false, errors.New("command is missing")
		}
		return action{Kind: kindShell, Target: ev.Command, Session: ev.ConversationID}, true, nil
	case "beforeMCPExecution":
		if ev.ToolName == "" {
			return action{}, false, errors.New("tool_name is missing")
		}
		return action{Kind: kindExec, Target: ev.ToolName, Args: cursorToolInput(ev.ToolInput), Session: ev.ConversationID}, true, nil
	case "":
		return action{}, false, errors.New("hook_event_name is missing")
	}
	// Cursor's version 1 contract has a closed set of events; none of the others is a pre-action
	// event that can be refused (beforeReadFile reads only, the rest run after the fact).
	return action{}, false, nil
}

// cursorToolInput accepts tool_input as an object or as a string holding one (Cursor sends the
// latter); any other string is passed as {"input": "..."}.
func cursorToolInput(raw json.RawMessage) map[string]any {
	var obj map[string]any
	if json.Unmarshal(raw, &obj) == nil {
		return obj
	}
	var text string
	if json.Unmarshal(raw, &text) != nil || text == "" {
		return nil
	}
	if json.Unmarshal([]byte(text), &obj) == nil && obj != nil {
		return obj
	}
	return map[string]any{"input": text}
}

func (c *cursor) respond(v verdict, stdout, _ io.Writer) int {
	switch c.event {
	case "beforeShellExecution", "beforeMCPExecution", "beforeReadFile":
	case "": // an event that could not be read: answered in the permission shape
	default:
		return 0 // an event this hook does not answer
	}
	out := map[string]string{"permission": "allow"}
	if v.Warning != "" {
		out["userMessage"] = v.Warning
	}
	if v.Decision != decisionAllow {
		msg := "agent-guard-hook: " + explain(v)
		out = map[string]string{"permission": "deny", "userMessage": msg, "agentMessage": msg}
	}
	_ = json.NewEncoder(stdout).Encode(out)
	return 0
}

// generic is agent-guard-hook's own pre-command contract for any other agent:
//
//	in:  {"kind": "shell|edit|fetch|exec", "target": "...", "args": {...}, "session": "..."}
//	     ("session" is optional: the session the agent's own run is kept for)
//	out: {"decision": "allow|deny|steer|require_approval", "reason": "...", "alternative": {...},
//	      "approval_url": "...", "request_id": "..."}
//
// Exit 0 for allow, 1 for anything else.
type generic struct{}

func (generic) parse(raw []byte) (action, bool, error) {
	var in struct {
		Kind    string         `json:"kind"`
		Target  string         `json:"target"`
		Args    map[string]any `json:"args"`
		Session string         `json:"session"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.More() {
		return action{}, false, errors.New(`the input must be one {"kind","target","args"} object`)
	}
	if !knownKind(in.Kind) {
		return action{}, false, errors.New("kind must be shell, edit, fetch or exec")
	}
	if in.Target == "" {
		return action{}, false, errors.New("target is required")
	}
	return action{Kind: in.Kind, Target: in.Target, Args: in.Args, Session: in.Session}, true, nil
}

func (generic) respond(v verdict, stdout, _ io.Writer) int {
	out := struct {
		Decision    string       `json:"decision"`
		Reason      string       `json:"reason,omitempty"`
		Alternative *alternative `json:"alternative,omitempty"`
		ApprovalURL string       `json:"approval_url,omitempty"`
		RequestID   string       `json:"request_id,omitempty"`
	}{v.Decision, v.Reason, v.Alternative, v.ApprovalURL, v.RequestID}
	_ = json.NewEncoder(stdout).Encode(out)
	if v.Decision == decisionAllow {
		return 0
	}
	return 1
}
