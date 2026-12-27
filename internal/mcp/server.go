// Package mcp implements Ammit's dependency-free, newline-delimited MCP
// server transport and request handling.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const ProtocolVersion = "2024-11-05"

var SupportedProtocolVersions = []string{ProtocolVersion}

type Backend interface {
	List(context.Context) (any, error)
	Config(context.Context, string) (any, error)
	ScanContainer(context.Context, string, ScanOptions) (any, error)
	ScanAll(context.Context, ScanOptions) (any, error)
	ScanHost(context.Context, ScanOptions) (any, error)
	Audit(context.Context, string, ScanOptions) (any, error)
	Coverage(context.Context, string, ScanOptions) (any, error)
	AttackPaths(context.Context, string, ScanOptions) (any, error)
	PlanRemediation(context.Context, string, string, ScanOptions) (any, error)
	VerifyRemediation(context.Context, string, string, string, ScanOptions) (any, error)
	CompareAudits(context.Context, string, string, ScanOptions) (any, error)
	ExplainRule(context.Context, string) (any, error)
	Stats(context.Context, string) (any, error)
	Recommend(context.Context, string) (any, error)
}

type ScanOptions struct {
	MinSeverity string
	IncludePass bool
	Source      string
	Selector    string
	Endpoint    string
	Namespace   string
	Context     string
	Kubeconfig  string
}

type Server struct {
	Backend Backend
	Name    string
	Version string
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func Serve(ctx context.Context, in io.Reader, out, diagnostics io.Writer, server Server) error {
	if server.Backend == nil {
		return errors.New("mcp backend is required")
	}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 16<<20)
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req request
		err := decodeStrict(line, &req)
		if err != nil {
			writeResponse(encoder, response{
				JSONRPC: "2.0", ID: json.RawMessage("null"),
				Error: &rpcError{Code: -32700, Message: "parse error", Data: err.Error()},
			})
			continue
		}
		if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
			if hasID(req.ID) {
				writeResponse(encoder, response{JSONRPC: "2.0", ID: req.ID,
					Error: &rpcError{Code: -32600, Message: "invalid request"}})
			}
			continue
		}
		result, rpcErr, notification := server.dispatch(ctx, req)
		if notification {
			continue
		}
		res := response{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rpcErr}
		if err := writeResponse(encoder, res); err != nil {
			return fmt.Errorf("write MCP response: %w", err)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read MCP input: %w", err)
	}
	_ = diagnostics
	return nil
}

func (s Server) dispatch(ctx context.Context, req request) (any, *rpcError, bool) {
	if strings.HasPrefix(req.Method, "notifications/") {
		return nil, nil, true
	}
	if !hasID(req.ID) {
		// JSON-RPC notifications never receive a response.
		return nil, nil, true
	}
	switch req.Method {
	case "initialize":
		result, err := s.initialize(req.Params)
		return result, err, false
	case "ping":
		return struct{}{}, nil, false
	case "tools/list":
		return map[string]any{"tools": tools()}, nil, false
	case "tools/call":
		result, err := s.callTool(ctx, req.Params)
		if err != nil {
			return nil, err, false
		}
		return result, nil, false
	case "resources/list":
		return map[string]any{"resources": Resources()}, nil, false
	case "resources/read":
		result, err := ReadResource(req.Params)
		if err != nil {
			return nil, err, false
		}
		return result, nil, false
	default:
		return nil, &rpcError{Code: -32601, Message: "method not found", Data: req.Method}, false
	}
}

type initializeParams struct {
	ProtocolVersion string          `json:"protocolVersion"`
	Capabilities    json.RawMessage `json:"capabilities"`
	ClientInfo      struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"clientInfo"`
}

func (s Server) initialize(raw json.RawMessage) (any, *rpcError) {
	var params initializeParams
	if err := decodeParams(raw, &params); err != nil {
		return nil, invalidParams(err)
	}
	if strings.TrimSpace(params.ProtocolVersion) == "" {
		return nil, invalidParams(errors.New("protocolVersion is required"))
	}
	protocolVersion := negotiateProtocolVersion(params.ProtocolVersion)
	name := strings.TrimSpace(s.Name)
	if name == "" {
		name = "ammit"
	}
	return struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    any    `json:"capabilities"`
		ServerInfo      any    `json:"serverInfo"`
		Instructions    string `json:"instructions,omitempty"`
	}{
		ProtocolVersion: protocolVersion,
		Capabilities: map[string]any{
			"tools":     map[string]any{"listChanged": false},
			"resources": map[string]any{"subscribe": false, "listChanged": false},
		},
		ServerInfo: map[string]any{"name": name, "version": s.Version},
		Instructions: "All tools are read-only. Docker Engine calls are GET-only and " +
			"configuration environment values are masked before they are returned.",
	}, nil
}

func negotiateProtocolVersion(requested string) string {
	requested = strings.TrimSpace(requested)
	for _, supported := range SupportedProtocolVersions {
		if requested == supported {
			return supported
		}
	}
	return ProtocolVersion
}

func decodeStrict(raw []byte, dst any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func hasID(raw json.RawMessage) bool {
	return len(raw) > 0 && string(bytes.TrimSpace(raw)) != "null"
}

func writeResponse(enc *json.Encoder, res response) error {
	return enc.Encode(res)
}
