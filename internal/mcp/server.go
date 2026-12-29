package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/vibhavs015-droid/topocheck/internal/render"
)

type CheckTopologyArgs struct {
	Dir      string   `json:"dir,omitempty"`
	Profiles []string `json:"profiles,omitempty"`
	Files    []string `json:"files,omitempty"`
}

type InspectEnvParityArgs struct {
	Dir     string `json:"dir,omitempty"`
	Env     string `json:"env,omitempty"`
	Example string `json:"example,omitempty"`
}

type Handler interface {
	CheckTopology(ctx context.Context, args CheckTopologyArgs) (render.Report, error)
	InspectEnvParity(ctx context.Context, args InspectEnvParityArgs) (render.Report, error)
}

type Server struct {
	handler Handler
	version string
}

func NewServer(h Handler, version string) *Server {
	return &Server{handler: h, version: version}
}

type toolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	IdempotentHint  bool `json:"idempotentHint"`
	OpenWorldHint   bool `json:"openWorldHint"`
}

type propertySchema struct {
	Type        string          `json:"type"`
	Description string          `json:"description,omitempty"`
	Items       *propertySchema `json:"items,omitempty"`
}

type inputSchema struct {
	Type                 string                    `json:"type"`
	Properties           map[string]propertySchema `json:"properties"`
	AdditionalProperties bool                      `json:"additionalProperties"`
}

type toolDefinition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema inputSchema     `json:"inputSchema"`
	Annotations toolAnnotations `json:"annotations"`
}

type toolsListResult struct {
	Tools []toolDefinition `json:"tools"`
}

var readOnlyAnnotations = toolAnnotations{
	ReadOnlyHint:    true,
	DestructiveHint: false,
	IdempotentHint:  true,
	OpenWorldHint:   false,
}

// ToolsListJSON returns the compact JSON result object for tools/list.
func ToolsListJSON() []byte {
	result := toolsListResult{
		Tools: []toolDefinition{
			{
				Name:        "check_topology",
				Description: "Read-only preflight of git worktrees, env key parity, Compose, Docker mounts, and host ports.",
				InputSchema: inputSchema{
					Type: "object",
					Properties: map[string]propertySchema{
						"dir":      {Type: "string", Description: "Repo directory"},
						"profiles": {Type: "array", Description: "Compose profiles", Items: &propertySchema{Type: "string"}},
						"files":    {Type: "array", Description: "Compose files", Items: &propertySchema{Type: "string"}},
					},
					AdditionalProperties: false,
				},
				Annotations: readOnlyAnnotations,
			},
			{
				Name:        "inspect_env_parity",
				Description: "Read-only env key parity check across worktrees, templates, and code.",
				InputSchema: inputSchema{
					Type: "object",
					Properties: map[string]propertySchema{
						"dir":     {Type: "string", Description: "Repo directory"},
						"env":     {Type: "string", Description: "Env file"},
						"example": {Type: "string", Description: "Example env file"},
					},
					AdditionalProperties: false,
				},
				Annotations: readOnlyAnnotations,
			},
		},
	}
	data, err := json.Marshal(result)
	if err != nil {
		return []byte("{}")
	}
	return data
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type contentItem struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolCallResult struct {
	Content []contentItem `json:"content"`
	IsError bool          `json:"isError"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type initializeResult struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    map[string]any `json:"capabilities"`
	ServerInfo      serverInfo     `json:"serverInfo"`
}

type serverInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

const protocolVersion = "2025-11-25"

func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	if r == nil || w == nil {
		return errors.New("mcp: nil reader or writer")
	}
	br := bufio.NewReader(r)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, readErr := br.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				if err := s.handleLine(ctx, trimmed, w); err != nil {
					return err
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

func (s *Server) handleLine(ctx context.Context, line []byte, w io.Writer) error {
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return writeResponse(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "parse error"},
		})
	}

	// JSON-RPC notifications (no id) never receive a response.
	if len(req.ID) == 0 {
		return nil
	}
	if req.Method == "" || req.JSONRPC != "2.0" {
		return writeResponse(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32600, Message: "invalid request"},
		})
	}

	switch req.Method {
	case "initialize":
		res, err := json.Marshal(initializeResult{
			ProtocolVersion: protocolVersion,
			Capabilities:    map[string]any{"tools": map[string]any{}},
			ServerInfo:      serverInfo{Name: "topocheck", Version: s.version},
		})
		if err != nil {
			return writeResponse(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32603, Message: "internal error"}})
		}
		return writeResponse(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: res})

	case "notifications/initialized":
		// Notification-only method; if an id was sent, acknowledge with empty result.
		return writeResponse(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage("{}")})

	case "ping":
		return writeResponse(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage("{}")})

	case "tools/list":
		return writeResponse(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: ToolsListJSON()})

	case "tools/call":
		result := s.handleToolsCall(ctx, req.Params)
		return writeResponse(w, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result})

	default:
		return writeResponse(w, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found"},
		})
	}
}

func (s *Server) handleToolsCall(ctx context.Context, rawParams json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(rawParams)) == 0 {
		return encodeToolResult("", true)
	}
	var params toolCallParams
	if err := json.Unmarshal(rawParams, &params); err != nil {
		return encodeToolResult("invalid params", true)
	}
	if s == nil || s.handler == nil {
		return encodeToolResult("handler unavailable", true)
	}

	switch params.Name {
	case "check_topology":
		var args CheckTopologyArgs
		if err := decodeStrictArguments(params.Arguments, &args); err != nil {
			return encodeToolResult("invalid arguments: "+err.Error(), true)
		}
		rep, err := s.handler.CheckTopology(ctx, args)
		if err != nil {
			return encodeToolResult(safeErrorMessage(err), true)
		}
		return encodeReport(rep)

	case "inspect_env_parity":
		var args InspectEnvParityArgs
		if err := decodeStrictArguments(params.Arguments, &args); err != nil {
			return encodeToolResult("invalid arguments: "+err.Error(), true)
		}
		rep, err := s.handler.InspectEnvParity(ctx, args)
		if err != nil {
			return encodeToolResult(safeErrorMessage(err), true)
		}
		return encodeReport(rep)

	default:
		return encodeToolResult("unknown tool", true)
	}
}

func decodeStrictArguments(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		trimmed = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing data")
		}
		return err
	}
	return nil
}

func encodeReport(rep render.Report) json.RawMessage {
	encoded, err := render.EncodeJSON(rep)
	if err != nil {
		return encodeToolResult(safeErrorMessage(err), true)
	}
	text := strings.TrimSpace(string(encoded))
	clear(encoded)
	if text == "" {
		return encodeToolResult("empty report", true)
	}
	return encodeToolResult(text, false)
}

func encodeToolResult(text string, isError bool) json.RawMessage {
	res := toolCallResult{
		Content: []contentItem{{Type: "text", Text: text}},
		IsError: isError,
	}
	data, err := json.Marshal(res)
	if err != nil {
		return json.RawMessage(`{"content":[{"type":"text","text":"internal error"}],"isError":true}`)
	}
	if err := render.CheckTripwire(data); err != nil {
		clear(data)
		fallback := toolCallResult{
			Content: []contentItem{{Type: "text", Text: "error redacted by output tripwire"}},
			IsError: true,
		}
		safe, _ := json.Marshal(fallback)
		return safe
	}
	return data
}

func safeErrorMessage(err error) string {
	if err == nil {
		return "tool error"
	}
	if errors.Is(err, render.ErrTripwireTriggered) {
		return "output tripwire triggered"
	}
	msg := render.SanitizeText(err.Error())
	// Never echo a credential-shaped error message.
	if render.CheckTripwire([]byte(msg)) != nil {
		return "tool error redacted by output tripwire"
	}
	if msg == "" {
		return "tool error"
	}
	return msg
}

var safeFallbackResponse = []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal error"}}`)

func writeResponse(w io.Writer, resp rpcResponse) error {
	line, err := json.Marshal(resp)
	if err != nil {
		line = append([]byte(nil), safeFallbackResponse...)
	} else if render.CheckTripwire(line) != nil {
		clear(line)
		line = fallbackWithID(resp.ID)
	}
	line = append(line, '\n')
	if _, err := w.Write(line); err != nil {
		clear(line)
		return err
	}
	clear(line)
	return nil
}

func fallbackWithID(id json.RawMessage) []byte {
	if len(id) == 0 || render.CheckTripwire(id) != nil {
		return append([]byte(nil), safeFallbackResponse...)
	}
	resp := rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: -32603, Message: "internal error"},
	}
	data, err := json.Marshal(resp)
	if err != nil || render.CheckTripwire(data) != nil {
		clear(data)
		return append([]byte(nil), safeFallbackResponse...)
	}
	return data
}
