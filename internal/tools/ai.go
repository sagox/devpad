package tools

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MCPFrame describes a single decoded MCP JSON-RPC 2.0 frame or LLM tool payload.
type MCPFrame struct {
	Index           int      `json:"index"`
	Kind            string   `json:"kind"` // "request" | "response" | "error" | "notification" | "tool-call" | "tool-schema"
	JSONRPC         string   `json:"jsonrpc,omitempty"`
	ID              string   `json:"id,omitempty"`
	Method          string   `json:"method,omitempty"`
	ToolName        string   `json:"tool_name,omitempty"`
	ProtocolVersion string   `json:"protocol_version,omitempty"`
	Summary         string   `json:"summary"`
	ErrorCode       *int64   `json:"error_code,omitempty"`
	ErrorMessage    string   `json:"error_message,omitempty"`
	Issues          []string `json:"issues,omitempty"`
	Payload         any      `json:"payload,omitempty"`
}

// MCPInspectResult holds structured diagnostics for MCP JSON-RPC 2.0 and LLM tool payloads.
type MCPInspectResult struct {
	Format      string     `json:"format"` // "json-rpc" | "json-rpc-batch" | "ndjson" | "content-length" | "llm-tool-payload"
	FrameCount  int        `json:"frame_count"`
	MethodCount int        `json:"method_count"`
	ToolNames   []string   `json:"tool_names,omitempty"`
	IssueCount  int        `json:"issue_count"`
	Issues      []string   `json:"issues,omitempty"`
	Frames      []MCPFrame `json:"frames"`
	Formatted   string     `json:"formatted"`
}

// InspectMCP parses single/batch/NDJSON/Content-Length MCP JSON-RPC 2.0 frames or OpenAI/Anthropic tool schemas/calls.
func InspectMCP(input string) (*MCPInspectResult, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, errors.New("mcp: input is empty")
	}

	var rawItems []any
	format := "json-rpc"

	if strings.Contains(trimmed, "Content-Length:") {
		frames, err := parseContentLengthFrames(trimmed)
		if err != nil {
			return nil, err
		}
		rawItems = frames
		format = "content-length"
	} else if strings.HasPrefix(trimmed, "[") {
		var arr []any
		if err := json.Unmarshal([]byte(trimmed), &arr); err != nil {
			return nil, fmt.Errorf("mcp: invalid JSON array: %w", err)
		}
		if len(arr) == 0 {
			return nil, errors.New("mcp: JSON array is empty")
		}
		rawItems = arr
		format = "json-rpc-batch"
	} else if strings.HasPrefix(trimmed, "{") {
		var single any
		if err := json.Unmarshal([]byte(trimmed), &single); err == nil {
			rawItems = []any{single}
		} else {
			items, ndErr := parseNDJSONObjects(trimmed)
			if ndErr != nil {
				return nil, fmt.Errorf("mcp: invalid JSON or NDJSON payload: %w", err)
			}
			rawItems = items
			format = "ndjson"
		}
	} else {
		return nil, errors.New("mcp: input must be JSON-RPC 2.0 object/array, NDJSON, or Content-Length stdio frames")
	}

	res := &MCPInspectResult{
		Format: format,
	}
	toolSet := make(map[string]struct{})
	methodSet := make(map[string]struct{})

	var prettyBlocks []string
	for idx, item := range rawItems {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("mcp: frame #%d is not a JSON object", idx+1)
		}

		frame := analyzeMCPObject(idx+1, obj, &res.Format, toolSet, methodSet)
		res.Frames = append(res.Frames, frame)
		for _, iss := range frame.Issues {
			res.Issues = append(res.Issues, fmt.Sprintf("Frame #%d: %s", frame.Index, iss))
		}
		if b, err := json.MarshalIndent(obj, "", "  "); err == nil {
			prettyBlocks = append(prettyBlocks, string(b))
		}
	}

	res.FrameCount = len(res.Frames)
	res.MethodCount = len(methodSet)
	res.IssueCount = len(res.Issues)
	for name := range toolSet {
		res.ToolNames = append(res.ToolNames, name)
	}
	sort.Strings(res.ToolNames)
	res.Formatted = strings.Join(prettyBlocks, "\n---\n")
	return res, nil
}

func parseContentLengthFrames(raw string) ([]any, error) {
	var out []any
	rest := raw
	for len(rest) > 0 {
		rest = strings.TrimLeft(rest, "\r\n \t")
		if rest == "" {
			break
		}
		idx := strings.Index(rest, "Content-Length:")
		if idx < 0 {
			return nil, errors.New("mcp: unexpected trailing content outside Content-Length frame")
		}
		if idx > 0 {
			rest = rest[idx:]
		}
		sepLen := 4
		hdrEnd := strings.Index(rest, "\r\n\r\n")
		if hdrEnd < 0 {
			hdrEnd = strings.Index(rest, "\n\n")
			sepLen = 2
		}
		if hdrEnd < 0 {
			return nil, errors.New("mcp: incomplete Content-Length header")
		}
		hdr := rest[:hdrEnd]
		length := -1
		for _, line := range strings.Split(hdr, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(strings.ToLower(line), "content-length:") {
				val := strings.TrimSpace(line[len("content-length:"):])
				n, err := strconv.Atoi(val)
				if err != nil || n <= 0 {
					return nil, fmt.Errorf("mcp: invalid Content-Length %q", val)
				}
				length = n
			}
		}
		if length <= 0 {
			return nil, errors.New("mcp: missing positive Content-Length header")
		}
		bodyStart := hdrEnd + sepLen
		if bodyStart+length > len(rest) {
			return nil, fmt.Errorf("mcp: Content-Length %d exceeds remaining payload (%d bytes)", length, len(rest)-bodyStart)
		}
		body := rest[bodyStart : bodyStart+length]
		rest = rest[bodyStart+length:]

		var obj any
		if err := json.Unmarshal([]byte(body), &obj); err != nil {
			return nil, fmt.Errorf("mcp: invalid JSON inside Content-Length frame: %w", err)
		}
		out = append(out, obj)
	}
	if len(out) == 0 {
		return nil, errors.New("mcp: no Content-Length frames decoded")
	}
	return out, nil
}

func parseNDJSONObjects(raw string) ([]any, error) {
	var out []any
	for i, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var obj any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		out = append(out, obj)
	}
	if len(out) == 0 {
		return nil, errors.New("empty NDJSON payload")
	}
	return out, nil
}

func analyzeMCPObject(idx int, obj map[string]any, format *string, toolSet, methodSet map[string]struct{}) MCPFrame {
	frame := MCPFrame{
		Index:   idx,
		Payload: obj,
	}

	if v, ok := obj["jsonrpc"].(string); ok {
		frame.JSONRPC = v
		if v != "2.0" {
			frame.Issues = append(frame.Issues, fmt.Sprintf("non-standard jsonrpc version %q (expected \"2.0\")", v))
		}
	}
	if idVal, exists := obj["id"]; exists && idVal != nil {
		frame.ID = formatAnyID(idVal)
	}
	if method, ok := obj["method"].(string); ok {
		frame.Method = method
		methodSet[method] = struct{}{}
	}

	params, _ := obj["params"].(map[string]any)
	result, hasResult := obj["result"]
	errObj, hasErr := obj["error"].(map[string]any)

	// Extract MCP protocolVersion or tool names from params/result
	if params != nil {
		if pv, ok := params["protocolVersion"].(string); ok {
			frame.ProtocolVersion = pv
		}
		if name, ok := params["name"].(string); ok && name != "" {
			frame.ToolName = name
			toolSet[name] = struct{}{}
		}
		if frame.Method == "tools/call" && frame.ToolName == "" {
			frame.Issues = append(frame.Issues, "tools/call missing params.name")
		}
	}

	if resMap, ok := result.(map[string]any); ok {
		if pv, ok := resMap["protocolVersion"].(string); ok {
			frame.ProtocolVersion = pv
		}
		if toolsArr, ok := resMap["tools"].([]any); ok {
			for _, rawT := range toolsArr {
				if tm, ok := rawT.(map[string]any); ok {
					if name, ok := tm["name"].(string); ok && name != "" {
						toolSet[name] = struct{}{}
					}
					validateToolSchema(tm, &frame.Issues)
				}
			}
		}
	}

	// Detect OpenAI / Anthropic / MCP standalone tool definitions or tool calls
	isLLMToolPayload := false
	if _, hasTools := obj["tools"]; hasTools && frame.JSONRPC == "" {
		isLLMToolPayload = true
		if toolsArr, ok := obj["tools"].([]any); ok {
			for _, rawT := range toolsArr {
				if tm, ok := rawT.(map[string]any); ok {
					extractLLMToolDef(tm, toolSet, &frame.Issues)
				}
			}
		}
	}
	if _, hasTC := obj["tool_calls"]; hasTC {
		isLLMToolPayload = true
		if tcArr, ok := obj["tool_calls"].([]any); ok {
			for _, rawTC := range tcArr {
				if tcm, ok := rawTC.(map[string]any); ok {
					extractOpenAIToolCall(tcm, &frame.ToolName, toolSet, &frame.Issues)
				}
			}
		}
	}
	if choices, ok := obj["choices"].([]any); ok && frame.JSONRPC == "" {
		for _, ch := range choices {
			if cm, ok := ch.(map[string]any); ok {
				if msg, ok := cm["message"].(map[string]any); ok {
					if tcArr, ok := msg["tool_calls"].([]any); ok {
						isLLMToolPayload = true
						for _, rawTC := range tcArr {
							if tcm, ok := rawTC.(map[string]any); ok {
								extractOpenAIToolCall(tcm, &frame.ToolName, toolSet, &frame.Issues)
							}
						}
					}
				}
			}
		}
	}
	if t, ok := obj["type"].(string); ok && t == "tool_use" && frame.JSONRPC == "" {
		isLLMToolPayload = true
		if name, ok := obj["name"].(string); ok && name != "" {
			frame.ToolName = name
			toolSet[name] = struct{}{}
		}
	}
	if contentArr, ok := obj["content"].([]any); ok && frame.JSONRPC == "" {
		for _, rawB := range contentArr {
			if bm, ok := rawB.(map[string]any); ok {
				if bt, _ := bm["type"].(string); bt == "tool_use" {
					isLLMToolPayload = true
					if name, ok := bm["name"].(string); ok && name != "" {
						frame.ToolName = name
						toolSet[name] = struct{}{}
					}
				}
			}
		}
	}
	if _, hasInputSchema := obj["inputSchema"]; hasInputSchema && frame.JSONRPC == "" {
		isLLMToolPayload = true
		if name, ok := obj["name"].(string); ok && name != "" {
			frame.ToolName = name
			toolSet[name] = struct{}{}
		}
		validateToolSchema(obj, &frame.Issues)
	}

	if isLLMToolPayload && *format == "json-rpc" {
		*format = "llm-tool-payload"
	}

	// Classify frame kind and summary
	switch {
	case hasErr:
		frame.Kind = "error"
		if code, ok := errObj["code"].(float64); ok {
			c := int64(code)
			frame.ErrorCode = &c
		}
		if msg, ok := errObj["message"].(string); ok {
			frame.ErrorMessage = msg
		}
		codeText := "error"
		if frame.ErrorCode != nil {
			codeText = fmt.Sprintf("error %d", *frame.ErrorCode)
		}
		frame.Summary = fmt.Sprintf("JSON-RPC %s (id=%s): %s", codeText, nonEmpty(frame.ID, "null"), frame.ErrorMessage)
	case frame.Method != "" && frame.ID != "":
		frame.Kind = "request"
		if frame.ToolName != "" {
			frame.Summary = fmt.Sprintf("%s -> %s (id=%s)", frame.Method, frame.ToolName, frame.ID)
		} else {
			frame.Summary = fmt.Sprintf("%s (id=%s)", frame.Method, frame.ID)
		}
	case frame.Method != "":
		frame.Kind = "notification"
		frame.Summary = fmt.Sprintf("notification %s", frame.Method)
	case hasResult:
		frame.Kind = "response"
		if len(toolSet) > 0 && frame.ToolName == "" {
			frame.Summary = fmt.Sprintf("response (id=%s, %d tool(s))", nonEmpty(frame.ID, "null"), len(toolSet))
		} else if frame.ProtocolVersion != "" {
			frame.Summary = fmt.Sprintf("response (id=%s, protocol=%s)", nonEmpty(frame.ID, "null"), frame.ProtocolVersion)
		} else {
			frame.Summary = fmt.Sprintf("response (id=%s)", nonEmpty(frame.ID, "null"))
		}
	case isLLMToolPayload:
		if _, hasTools := obj["tools"]; hasTools {
			frame.Kind = "tool-schema"
			frame.Summary = fmt.Sprintf("LLM tool schema (%d tool(s))", len(toolSet))
		} else if _, hasIS := obj["inputSchema"]; hasIS {
			frame.Kind = "tool-schema"
			frame.Summary = fmt.Sprintf("MCP tool schema (%s)", nonEmpty(frame.ToolName, "unnamed"))
		} else {
			frame.Kind = "tool-call"
			frame.Summary = fmt.Sprintf("LLM tool call (%s)", nonEmpty(frame.ToolName, "tool"))
		}
	default:
		frame.Kind = "unknown"
		frame.Issues = append(frame.Issues, "missing jsonrpc \"method\", \"result\", \"error\", or tool-call fields")
		frame.Summary = "Unclassified JSON-RPC / JSON object"
	}

	return frame
}

func validateToolSchema(tm map[string]any, issues *[]string) {
	name, _ := tm["name"].(string)
	if strings.TrimSpace(name) == "" {
		*issues = append(*issues, "tool definition missing non-empty \"name\"")
		name = "<unnamed>"
	}
	if desc, _ := tm["description"].(string); strings.TrimSpace(desc) == "" {
		*issues = append(*issues, fmt.Sprintf("tool %q missing \"description\"", name))
	}
	schema, _ := tm["inputSchema"].(map[string]any)
	if schema == nil {
		schema, _ = tm["input_schema"].(map[string]any)
	}
	if schema == nil {
		schema, _ = tm["parameters"].(map[string]any)
	}
	if schema == nil {
		*issues = append(*issues, fmt.Sprintf("tool %q missing inputSchema/parameters object", name))
		return
	}
	props, _ := schema["properties"].(map[string]any)
	if reqArr, ok := schema["required"].([]any); ok {
		for _, r := range reqArr {
			reqName, _ := r.(string)
			if reqName != "" && (props == nil || props[reqName] == nil) {
				*issues = append(*issues, fmt.Sprintf("tool %q marks %q required, but it is absent from properties", name, reqName))
			}
		}
	}
}

func extractLLMToolDef(tm map[string]any, toolSet map[string]struct{}, issues *[]string) {
	if fn, ok := tm["function"].(map[string]any); ok {
		if name, ok := fn["name"].(string); ok && name != "" {
			toolSet[name] = struct{}{}
		}
		validateToolSchema(fn, issues)
		return
	}
	if name, ok := tm["name"].(string); ok && name != "" {
		toolSet[name] = struct{}{}
	}
	validateToolSchema(tm, issues)
}

func extractOpenAIToolCall(tcm map[string]any, frameTool *string, toolSet map[string]struct{}, issues *[]string) {
	fn, ok := tcm["function"].(map[string]any)
	if !ok {
		return
	}
	name, _ := fn["name"].(string)
	if name != "" {
		toolSet[name] = struct{}{}
		if *frameTool == "" {
			*frameTool = name
		}
	}
	if argsStr, ok := fn["arguments"].(string); ok && strings.TrimSpace(argsStr) != "" {
		var parsed any
		if err := json.Unmarshal([]byte(argsStr), &parsed); err != nil {
			*issues = append(*issues, fmt.Sprintf("tool call %q has invalid JSON arguments: %v", nonEmpty(name, "unknown"), err))
		}
	}
}

func formatAnyID(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		if t == math.Trunc(t) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func nonEmpty(val, fallback string) string {
	if strings.TrimSpace(val) == "" {
		return fallback
	}
	return val
}

// SSEEvent represents one decoded Server-Sent Event frame.
type SSEEvent struct {
	Index    int    `json:"index"`
	Event    string `json:"event"`
	ID       string `json:"id,omitempty"`
	Retry    string `json:"retry,omitempty"`
	Done     bool   `json:"done,omitempty"`
	Data     string `json:"data"`
	DataJSON any    `json:"data_json,omitempty"`
}

// SSEToolCall represents a reassembled streamed tool call.
type SSEToolCall struct {
	Index     int    `json:"index"`
	ID        string `json:"id,omitempty"`
	Name      string `json:"name,omitempty"`
	Arguments string `json:"arguments,omitempty"`
}

// SSEResult holds parsed SSE frames and reassembled LLM/MCP response data.
type SSEResult struct {
	Flavor        string        `json:"flavor"` // "openai-chat" | "openai-responses" | "anthropic-messages" | "gemini" | "mcp-sse" | "generic-sse"
	EventCount    int           `json:"event_count"`
	JSONCount     int           `json:"json_count"`
	Done          bool          `json:"done"`
	Model         string        `json:"model,omitempty"`
	FinishReason  string        `json:"finish_reason,omitempty"`
	Text          string        `json:"text"`
	Reasoning     string        `json:"reasoning,omitempty"`
	ToolCalls     []SSEToolCall `json:"tool_calls,omitempty"`
	Usage         map[string]any `json:"usage,omitempty"`
	Events        []SSEEvent    `json:"events"`
}

// DecodeSSE parses a raw text/event-stream payload and reassembles streamed LLM or MCP chunks.
func DecodeSSE(input string) (*SSEResult, error) {
	normalized := strings.ReplaceAll(input, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	if strings.TrimSpace(normalized) == "" {
		return nil, errors.New("sse: input is empty")
	}

	rawBlocks := splitSSEBlocks(normalized)
	res := &SSEResult{
		Flavor: "generic-sse",
	}

	tcMap := make(map[int]*sseToolAcc)
	var textBuf strings.Builder
	var reasonBuf strings.Builder

	for _, lines := range rawBlocks {
		var ev SSEEvent
		var dataLines []string
		hasField := false

		for _, line := range lines {
			if strings.HasPrefix(line, ":") {
				continue // SSE comment / keepalive
			}
			field, val, hasColon := strings.Cut(line, ":")
			if !hasColon {
				field = line
				val = ""
			} else if strings.HasPrefix(val, " ") {
				val = val[1:]
			}

			switch field {
			case "event":
				ev.Event = val
				hasField = true
			case "data":
				dataLines = append(dataLines, val)
				hasField = true
			case "id":
				ev.ID = val
				hasField = true
			case "retry":
				ev.Retry = val
				hasField = true
			}
		}

		if !hasField {
			continue
		}
		if ev.Event == "" {
			ev.Event = "message"
		}
		ev.Index = len(res.Events) + 1
		ev.Data = strings.Join(dataLines, "\n")

		if strings.TrimSpace(ev.Data) == "[DONE]" {
			ev.Done = true
			res.Done = true
		} else if strings.TrimSpace(ev.Data) != "" {
			var parsed any
			if err := json.Unmarshal([]byte(ev.Data), &parsed); err == nil {
				ev.DataJSON = parsed
				res.JSONCount++
				if obj, ok := parsed.(map[string]any); ok {
					extractSSEChunk(obj, ev.Event, res, &textBuf, &reasonBuf, tcMap)
				}
			}
		}
		res.Events = append(res.Events, ev)
	}

	if len(res.Events) == 0 {
		return nil, errors.New("sse: no valid SSE event/data lines found")
	}

	res.EventCount = len(res.Events)
	res.Text = textBuf.String()
	res.Reasoning = reasonBuf.String()

	if len(tcMap) > 0 {
		var idxs []int
		for k := range tcMap {
			idxs = append(idxs, k)
		}
		sort.Ints(idxs)
		for _, i := range idxs {
			acc := tcMap[i]
			res.ToolCalls = append(res.ToolCalls, SSEToolCall{
				Index:     i,
				ID:        acc.id,
				Name:      acc.name,
				Arguments: acc.args.String(),
			})
		}
	}

	return res, nil
}

type sseToolAcc struct {
	id   string
	name string
	args strings.Builder
}

func splitSSEBlocks(normalized string) [][]string {
	var blocks [][]string
	var cur []string
	for _, line := range strings.Split(normalized, "\n") {
		if line == "" {
			if len(cur) > 0 {
				blocks = append(blocks, cur)
				cur = nil
			}
			continue
		}
		cur = append(cur, line)
	}
	if len(cur) > 0 {
		blocks = append(blocks, cur)
	}
	return blocks
}

func extractSSEChunk(
	obj map[string]any,
	evName string,
	res *SSEResult,
	textBuf *strings.Builder,
	reasonBuf *strings.Builder,
	tcMap map[int]*sseToolAcc,
) {
	ensureTC := func(idx int) *sseToolAcc {
		acc, ok := tcMap[idx]
		if !ok {
			acc = &sseToolAcc{}
			tcMap[idx] = acc
		}
		return acc
	}

	if m, ok := obj["model"].(string); ok && m != "" && res.Model == "" {
		res.Model = m
	}
	if u, ok := obj["usage"].(map[string]any); ok {
		res.Usage = u
	}

	// MCP over SSE (JSON-RPC 2.0 inside SSE data)
	if _, isRPC := obj["jsonrpc"]; isRPC {
		res.Flavor = "mcp-sse"
		return
	}

	// OpenAI Chat Completions stream
	if choices, ok := obj["choices"].([]any); ok {
		res.Flavor = "openai-chat"
		for _, rawCh := range choices {
			cm, ok := rawCh.(map[string]any)
			if !ok {
				continue
			}
			if fr, ok := cm["finish_reason"].(string); ok && fr != "" {
				res.FinishReason = fr
			}
			delta, _ := cm["delta"].(map[string]any)
			if delta == nil {
				continue
			}
			if content, ok := delta["content"].(string); ok {
				textBuf.WriteString(content)
			}
			if rc, ok := delta["reasoning_content"].(string); ok {
				reasonBuf.WriteString(rc)
			}
			if tcArr, ok := delta["tool_calls"].([]any); ok {
				for pos, rawTC := range tcArr {
					tcm, ok := rawTC.(map[string]any)
					if !ok {
						continue
					}
					idx := pos
					if iv, ok := tcm["index"].(float64); ok {
						idx = int(iv)
					}
					acc := ensureTC(idx)
					if id, ok := tcm["id"].(string); ok && id != "" {
						acc.id = id
					}
					if fn, ok := tcm["function"].(map[string]any); ok {
						if name, ok := fn["name"].(string); ok && name != "" {
							acc.name = name
						}
						if args, ok := fn["arguments"].(string); ok {
							acc.args.WriteString(args)
						}
					}
				}
			}
		}
		return
	}

	// OpenAI Responses API stream
	if typ, ok := obj["type"].(string); ok && strings.HasPrefix(typ, "response.") {
		res.Flavor = "openai-responses"
		if typ == "response.output_text.delta" {
			if delta, ok := obj["delta"].(string); ok {
				textBuf.WriteString(delta)
			}
		} else if typ == "response.completed" {
			if rObj, ok := obj["response"].(map[string]any); ok {
				if m, ok := rObj["model"].(string); ok && res.Model == "" {
					res.Model = m
				}
				if u, ok := rObj["usage"].(map[string]any); ok {
					res.Usage = u
				}
			}
			if res.FinishReason == "" {
				res.FinishReason = "completed"
			}
		}
		return
	}

	// Anthropic Messages stream
	if typ, ok := obj["type"].(string); ok && (strings.HasPrefix(evName, "message_") || strings.HasPrefix(evName, "content_block_") || typ == "content_block_delta" || typ == "message_start" || typ == "message_delta") {
		res.Flavor = "anthropic-messages"
		switch typ {
		case "message_start":
			if msg, ok := obj["message"].(map[string]any); ok {
				if m, ok := msg["model"].(string); ok && m != "" {
					res.Model = m
				}
				if u, ok := msg["usage"].(map[string]any); ok {
					res.Usage = u
				}
			}
		case "content_block_start":
			idx := 0
			if iv, ok := obj["index"].(float64); ok {
				idx = int(iv)
			}
			if cb, ok := obj["content_block"].(map[string]any); ok {
				if bt, _ := cb["type"].(string); bt == "tool_use" {
					acc := ensureTC(idx)
					if id, ok := cb["id"].(string); ok {
						acc.id = id
					}
					if name, ok := cb["name"].(string); ok {
						acc.name = name
					}
				}
			}
		case "content_block_delta":
			idx := 0
			if iv, ok := obj["index"].(float64); ok {
				idx = int(iv)
			}
			if delta, ok := obj["delta"].(map[string]any); ok {
				dt, _ := delta["type"].(string)
				switch dt {
				case "text_delta":
					if txt, ok := delta["text"].(string); ok {
						textBuf.WriteString(txt)
					}
				case "thinking_delta":
					if th, ok := delta["thinking"].(string); ok {
						reasonBuf.WriteString(th)
					}
				case "input_json_delta":
					if pj, ok := delta["partial_json"].(string); ok {
						acc := ensureTC(idx)
						acc.args.WriteString(pj)
					}
				}
			}
		case "message_delta":
			if delta, ok := obj["delta"].(map[string]any); ok {
				if sr, ok := delta["stop_reason"].(string); ok && sr != "" {
					res.FinishReason = sr
				}
			}
			if u, ok := obj["usage"].(map[string]any); ok {
				res.Usage = u
			}
		case "message_stop":
			res.Done = true
		}
		return
	}

	// Gemini SSE stream
	if cands, ok := obj["candidates"].([]any); ok {
		res.Flavor = "gemini"
		for _, rawC := range cands {
			cm, ok := rawC.(map[string]any)
			if !ok {
				continue
			}
			if fr, ok := cm["finishReason"].(string); ok && fr != "" {
				res.FinishReason = fr
			}
			if content, ok := cm["content"].(map[string]any); ok {
				if parts, ok := content["parts"].([]any); ok {
					for _, rawP := range parts {
						if pm, ok := rawP.(map[string]any); ok {
							if txt, ok := pm["text"].(string); ok {
								textBuf.WriteString(txt)
							}
						}
					}
				}
			}
		}
		if u, ok := obj["usageMetadata"].(map[string]any); ok {
			res.Usage = u
		}
	}
}

// ModelTokenPricing estimates prompt/output cost and context usage for a single model.
type ModelTokenPricing struct {
	Model          string  `json:"model"`
	Provider       string  `json:"provider"`
	ContextWindow  int     `json:"context_window"`
	ContextPct     float64 `json:"context_pct"`
	InputPer1MUSD  float64 `json:"input_per_1m_usd"`
	OutputPer1MUSD float64 `json:"output_per_1m_usd"`
	InputCostUSD   float64 `json:"input_cost_usd"`
	OutputCostUSD  float64 `json:"output_cost_usd"`
}

// TokenEstimateResult holds deterministic offline token, density, and cost estimates.
type TokenEstimateResult struct {
	Bytes             int                 `json:"bytes"`
	Chars             int                 `json:"chars"`
	Words             int                 `json:"words"`
	Lines             int                 `json:"lines"`
	ContentProfile    string              `json:"content_profile"` // "prose" | "code-or-json" | "cjk-dense"
	EstimatedTokens   int                 `json:"estimated_tokens"`
	CharsPerToken     float64             `json:"chars_per_token"`
	EstimateNote      string              `json:"estimate_note"`
	Models            []ModelTokenPricing `json:"models"`
}

type modelSpec struct {
	name      string
	provider  string
	ctxWindow int
	inPer1M   float64
	outPer1M  float64
}

var frontierModels = []modelSpec{
	{name: "claude-sonnet-5.6", provider: "Anthropic", ctxWindow: 1_000_000, inPer1M: 3.00, outPer1M: 15.00},
	{name: "claude-opus-5.6", provider: "Anthropic", ctxWindow: 1_000_000, inPer1M: 15.00, outPer1M: 75.00},
	{name: "claude-sonnet-4.5", provider: "Anthropic", ctxWindow: 200_000, inPer1M: 3.00, outPer1M: 15.00},
	{name: "gpt-6.3-astra", provider: "OpenAI", ctxWindow: 1_000_000, inPer1M: 2.50, outPer1M: 15.00},
	{name: "gpt-5", provider: "OpenAI", ctxWindow: 400_000, inPer1M: 1.25, outPer1M: 10.00},
	{name: "gpt-4o", provider: "OpenAI", ctxWindow: 128_000, inPer1M: 2.50, outPer1M: 10.00},
	{name: "gemini-helium", provider: "Google", ctxWindow: 2_000_000, inPer1M: 1.25, outPer1M: 10.00},
	{name: "gemini-2.5-flash", provider: "Google", ctxWindow: 1_048_576, inPer1M: 0.30, outPer1M: 2.50},
	{name: "deepseek-v4", provider: "DeepSeek", ctxWindow: 256_000, inPer1M: 0.28, outPer1M: 0.42},
	{name: "kimi-k3", provider: "Moonshot", ctxWindow: 256_000, inPer1M: 0.60, outPer1M: 2.50},
}

// EstimateTokens computes a deterministic offline BPE token approximation and frontier model cost table.
func EstimateTokens(input string, modelFilter string) (*TokenEstimateResult, error) {
	if input == "" {
		return nil, errors.New("tokens: input is empty")
	}

	statsRes, err := TransformText(input, "stats")
	if err != nil {
		return nil, err
	}
	st := statsRes.Stats

	tokens, profile := estimateTokenCount(input)
	if tokens < 1 && len(input) > 0 {
		tokens = 1
	}

	charsPerToken := 0.0
	if tokens > 0 {
		charsPerToken = math.Round((float64(st.Chars)/float64(tokens))*100) / 100
	}

	filterLower := strings.ToLower(strings.TrimSpace(modelFilter))
	var models []ModelTokenPricing
	for _, spec := range frontierModels {
		if filterLower != "" && !strings.Contains(strings.ToLower(spec.name), filterLower) && !strings.Contains(strings.ToLower(spec.provider), filterLower) {
			continue
		}
		ctxPct := math.Round((float64(tokens)/float64(spec.ctxWindow)*100.0)*10000) / 10000
		inCost := math.Round((float64(tokens)/1_000_000.0*spec.inPer1M)*1_000_000) / 1_000_000
		outCost := math.Round((float64(tokens)/1_000_000.0*spec.outPer1M)*1_000_000) / 1_000_000
		models = append(models, ModelTokenPricing{
			Model:          spec.name,
			Provider:       spec.provider,
			ContextWindow:  spec.ctxWindow,
			ContextPct:     ctxPct,
			InputPer1MUSD:  spec.inPer1M,
			OutputPer1MUSD: spec.outPer1M,
			InputCostUSD:   inCost,
			OutputCostUSD:  outCost,
		})
	}
	if filterLower != "" && len(models) == 0 {
		return nil, fmt.Errorf("tokens: no built-in model matched %q", modelFilter)
	}

	return &TokenEstimateResult{
		Bytes:           st.Bytes,
		Chars:           st.Chars,
		Words:           st.Words,
		Lines:           st.Lines,
		ContentProfile:  profile,
		EstimatedTokens: tokens,
		CharsPerToken:   charsPerToken,
		EstimateNote:    "Deterministic offline BPE heuristic (~±10-15% vs model-specific tiktoken/SentencePiece; zero tokenizer downloads).",
		Models:          models,
	}, nil
}

func estimateTokenCount(input string) (int, string) {
	totalRunes := 0
	cjkRunes := 0
	punctOrSymbol := 0
	whitespace := 0

	// Split into rough BPE-like chunks: word runs, digit runs, CJK runes, punctuation clusters, whitespace
	tokenUnits := 0.0
	i := 0
	for i < len(input) {
		r, size := utf8.DecodeRuneInString(input[i:])
		totalRunes++
		if unicode.IsSpace(r) {
			whitespace++
			// Newlines/indent spaces often merge or cost ~0.35 tokens per whitespace run
			j := i + size
			wsCount := 1
			for j < len(input) {
				nr, ns := utf8.DecodeRuneInString(input[j:])
				if !unicode.IsSpace(nr) {
					break
				}
				whitespace++
				totalRunes++
				wsCount++
				j += ns
			}
			tokenUnits += math.Max(0.35, float64(wsCount)/4.0)
			i = j
			continue
		}

		if isCJK(r) {
			cjkRunes++
			// CJK characters typically map to ~1.2-1.5 tokens across BPE vocabularies
			tokenUnits += 1.35
			i += size
			continue
		}

		if unicode.IsLetter(r) {
			j := i + size
			charCount := 1
			for j < len(input) {
				nr, ns := utf8.DecodeRuneInString(input[j:])
				if !unicode.IsLetter(nr) && nr != '_' {
					break
				}
				if isCJK(nr) {
					break
				}
				totalRunes++
				charCount++
				j += ns
			}
			// Typical BPE averages ~4.2 letters/word-chunk per token (minimum 1 token)
			tokenUnits += math.Max(1.0, float64(charCount)/4.2)
			i = j
			continue
		}

		if unicode.IsDigit(r) {
			j := i + size
			digits := 1
			for j < len(input) {
				nr, ns := utf8.DecodeRuneInString(input[j:])
				if !unicode.IsDigit(nr) {
					break
				}
				totalRunes++
				digits++
				j += ns
			}
			// Digits split every 1-3 chars in cl100k/o200k/Claude BPE
			tokenUnits += math.Ceil(float64(digits) / 2.5)
			i = j
			continue
		}

		// Punctuation / symbols
		punctOrSymbol++
		j := i + size
		pCount := 1
		for j < len(input) {
			nr, ns := utf8.DecodeRuneInString(input[j:])
			if unicode.IsSpace(nr) || unicode.IsLetter(nr) || unicode.IsDigit(nr) {
				break
			}
			totalRunes++
			punctOrSymbol++
			pCount++
			j += ns
		}
		tokenUnits += math.Max(0.85, float64(pCount)*0.75)
		i = j
	}

	profile := "prose"
	if totalRunes > 0 {
		if float64(cjkRunes)/float64(totalRunes) > 0.20 {
			profile = "cjk-dense"
		} else if float64(punctOrSymbol)/float64(totalRunes) > 0.14 || looksLikeStructuredCode(input) {
			profile = "code-or-json"
		}
	}

	return int(math.Round(tokenUnits)), profile
}

func isCJK(r rune) bool {
	return unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Hangul)
}

func looksLikeStructuredCode(s string) bool {
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var v any
		if json.Unmarshal([]byte(trimmed), &v) == nil {
			return true
		}
	}
	return bytes.Count([]byte(s), []byte("{")) >= 3 && bytes.Count([]byte(s), []byte("}")) >= 3
}
