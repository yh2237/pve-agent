package relay

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// requestSummary is what inspectRequest learned from one client POST body.
type requestSummary struct {
	toolsListIDs    map[string]bool
	filterToolsList bool
	denied          []deniedCall
	batch           bool
}

type deniedCall struct {
	id   json.RawMessage
	tool string
}

// inspectRequest parses a JSON-RPC message or batch, records tools/list IDs
// (so their responses can be filtered) and rejects tools/call requests whose
// tool is not allowed.
func inspectRequest(body []byte, allowed func(string) bool) (*requestSummary, error) {
	trim := bytes.TrimSpace(body)
	if len(trim) == 0 {
		return nil, errors.New("empty request body")
	}
	s := &requestSummary{toolsListIDs: map[string]bool{}}
	switch trim[0] {
	case '[':
		s.batch = true
		var items []json.RawMessage
		if err := json.Unmarshal(trim, &items); err != nil {
			return nil, err
		}
		for _, item := range items {
			if err := inspectMessage(item, s, allowed); err != nil {
				return nil, err
			}
		}
	case '{':
		if err := inspectMessage(trim, s, allowed); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("not a JSON-RPC message")
	}
	return s, nil
}

func inspectMessage(raw json.RawMessage, s *requestSummary, allowed func(string) bool) error {
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil {
		return err
	}
	switch msg.Method {
	case "tools/list":
		id := bytes.TrimSpace(msg.ID)
		if len(id) > 0 && !bytes.Equal(id, []byte("null")) {
			s.toolsListIDs[string(id)] = true
			s.filterToolsList = true
		}
	case "tools/call":
		var p struct {
			Name string `json:"name"`
		}
		if len(bytes.TrimSpace(msg.Params)) > 0 {
			// Malformed params leave Name empty, which matches no concrete
			// allowlist entry and is refused unless "*" was configured.
			_ = json.Unmarshal(msg.Params, &p)
		}
		if !allowed(p.Name) {
			id := bytes.TrimSpace(msg.ID)
			if len(id) == 0 {
				id = json.RawMessage("null")
			}
			s.denied = append(s.denied, deniedCall{id: id, tool: p.Name})
		}
	}
	return nil
}

type rpcErrorResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Error   rpcError        `json:"error"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func writeDenied(w http.ResponseWriter, s *requestSummary) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	if s.batch {
		out := make([]rpcErrorResponse, 0, len(s.denied))
		for _, d := range s.denied {
			out = append(out, deniedResponse(d))
		}
		_ = enc.Encode(out)
		return
	}
	_ = enc.Encode(deniedResponse(s.denied[0]))
}

func deniedResponse(d deniedCall) rpcErrorResponse {
	msg := "tool is not allowed by this relay's allowlist"
	if d.tool != "" {
		msg = fmt.Sprintf("tool %q is not allowed by this relay's allowlist", d.tool)
	}
	return rpcErrorResponse{
		JSONRPC: "2.0",
		ID:      d.id,
		Error:   rpcError{Code: -32602, Message: msg},
	}
}

// filterToolsListJSON removes tools that allowed rejects from JSON-RPC
// tools/list responses. Responses to other request IDs and non-response bodies
// are returned unchanged.
func filterToolsListJSON(body []byte, ids map[string]bool, allowed func(string) bool) ([]byte, bool) {
	trim := bytes.TrimSpace(body)
	if len(trim) == 0 {
		return body, false
	}
	switch trim[0] {
	case '[':
		var items []json.RawMessage
		if err := json.Unmarshal(trim, &items); err != nil {
			return body, false
		}
		changed := false
		for i, item := range items {
			if out, ok := filterToolsListMessage(item, ids, allowed); ok {
				items[i] = out
				changed = true
			}
		}
		if !changed {
			return body, false
		}
		out, err := json.Marshal(items)
		if err != nil {
			return body, false
		}
		return out, true
	case '{':
		if out, ok := filterToolsListMessage(trim, ids, allowed); ok {
			return out, true
		}
	}
	return body, false
}

func filterToolsListMessage(raw json.RawMessage, ids map[string]bool, allowed func(string) bool) ([]byte, bool) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, false
	}
	id, ok := obj["id"]
	if !ok || !ids[string(bytes.TrimSpace(id))] {
		return nil, false
	}
	resultRaw, ok := obj["result"]
	if !ok {
		return nil, false
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(resultRaw, &result); err != nil {
		return nil, false
	}
	toolsRaw, ok := result["tools"]
	if !ok {
		return nil, false
	}
	var tools []json.RawMessage
	if err := json.Unmarshal(toolsRaw, &tools); err != nil {
		return nil, false
	}
	filtered := make([]json.RawMessage, 0, len(tools))
	for _, tool := range tools {
		var meta struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(tool, &meta); err != nil {
			continue
		}
		if allowed(meta.Name) {
			filtered = append(filtered, tool)
		}
	}
	if len(filtered) == len(tools) {
		return nil, false
	}
	toolsJSON, err := json.Marshal(filtered)
	if err != nil {
		return nil, false
	}
	result["tools"] = toolsJSON
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return nil, false
	}
	obj["result"] = resultJSON
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, false
	}
	return out, true
}
