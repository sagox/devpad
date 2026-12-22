package tools

import (
	"strings"
	"testing"
)

func TestInspectMCPRoundTripsFramesAndSchemas(t *testing.T) {
	ndjson := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"claude-code"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"decode_jwt","arguments":{"token":"a.b.c"}}}
{"jsonrpc":"2.0","id":3,"error":{"code":-32601,"message":"Method not found"}}`

	res, err := InspectMCP(ndjson)
	if err != nil {
		t.Fatalf("InspectMCP failed: %v", err)
	}
	if res.Format != "ndjson" {
		t.Fatalf("expected ndjson format, got %q", res.Format)
	}
	if res.FrameCount != 3 {
		t.Fatalf("expected 3 frames, got %d", res.FrameCount)
	}
	if res.Frames[0].Kind != "request" || res.Frames[0].ProtocolVersion != "2024-11-05" {
		t.Fatalf("unexpected frame 0: %+v", res.Frames[0])
	}
	if res.Frames[1].ToolName != "decode_jwt" {
		t.Fatalf("expected tool_name decode_jwt, got %q", res.Frames[1].ToolName)
	}
	if res.Frames[2].Kind != "error" || res.Frames[2].ErrorCode == nil || *res.Frames[2].ErrorCode != -32601 {
		t.Fatalf("unexpected error frame: %+v", res.Frames[2])
	}

	// Content-Length stdio framing + schema validation issue detection
	payload := `{"jsonrpc":"2.0","id":4,"result":{"tools":[{"name":"broken_tool","inputSchema":{"type":"object","properties":{"a":{"type":"string"}},"required":["a","missing_prop"]}}]}}`
	framed := "Content-Length: " + itoaTest(len(payload)) + "\r\n\r\n" + payload
	clRes, err := InspectMCP(framed)
	if err != nil {
		t.Fatalf("Content-Length InspectMCP failed: %v", err)
	}
	if clRes.Format != "content-length" {
		t.Fatalf("expected content-length format, got %q", clRes.Format)
	}
	if clRes.IssueCount < 2 {
		t.Fatalf("expected missing description + missing required prop issues, got %v", clRes.Issues)
	}

	// OpenAI tool call with invalid JSON arguments
	oai := `{"tool_calls":[{"id":"call_1","type":"function","function":{"name":"search_docs","arguments":"{bad json"}}]}`
	oaiRes, err := InspectMCP(oai)
	if err != nil {
		t.Fatalf("OpenAI tool call InspectMCP failed: %v", err)
	}
	if oaiRes.Format != "llm-tool-payload" || oaiRes.IssueCount == 0 {
		t.Fatalf("expected llm-tool-payload with JSON args error, got %+v", oaiRes)
	}
}

func TestDecodeSSEOpenAIAndAnthropicStreams(t *testing.T) {
	openaiStream := strings.Join([]string{
		`data: {"id":"chatcmpl-1","model":"gpt-4o","choices":[{"index":0,"delta":{"role":"assistant","content":"Hello "},"finish_reason":null}]}`,
		``,
		`data: {"id":"chatcmpl-1","model":"gpt-4o","choices":[{"index":0,"delta":{"content":"world!","tool_calls":[{"index":0,"id":"call_abc","function":{"name":"get_weather","arguments":"{\"city\":\"SF\""}}]},"finish_reason":null}]}`,
		``,
		`data: {"id":"chatcmpl-1","model":"gpt-4o","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"}"}}]},"finish_reason":"tool_calls"}]}`,
		``,
		`data: [DONE]`,
		``,
	}, "\n")

	res, err := DecodeSSE(openaiStream)
	if err != nil {
		t.Fatalf("DecodeSSE OpenAI failed: %v", err)
	}
	if res.Flavor != "openai-chat" || !res.Done || res.Model != "gpt-4o" {
		t.Fatalf("unexpected OpenAI SSE header: %+v", res)
	}
	if res.Text != "Hello world!" {
		t.Fatalf("expected reassembled text 'Hello world!', got %q", res.Text)
	}
	if len(res.ToolCalls) != 1 || res.ToolCalls[0].Name != "get_weather" || res.ToolCalls[0].Arguments != `{"city":"SF"}` {
		t.Fatalf("unexpected tool calls: %+v", res.ToolCalls)
	}

	anthropicStream := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"model":"claude-sonnet-4.5","usage":{"input_tokens":120}}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Checking..."}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"All clear."}}`,
		``,
		`event: message_delta`,
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":14}}`,
		``,
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
		``,
	}, "\n")

	ares, err := DecodeSSE(anthropicStream)
	if err != nil {
		t.Fatalf("DecodeSSE Anthropic failed: %v", err)
	}
	if ares.Flavor != "anthropic-messages" || ares.Text != "All clear." || ares.Reasoning != "Checking..." || !ares.Done || ares.FinishReason != "end_turn" {
		t.Fatalf("unexpected Anthropic SSE result: %+v", ares)
	}
}

func TestEstimateTokensProfilesAndModelFilter(t *testing.T) {
	prose, err := EstimateTokens("Write a concise unit test for the JSON-RPC parser in Go.", "")
	if err != nil {
		t.Fatalf("EstimateTokens prose failed: %v", err)
	}
	if prose.EstimatedTokens < 8 || prose.EstimatedTokens > 25 || prose.ContentProfile != "prose" {
		t.Fatalf("unexpected prose token estimate: %+v", prose)
	}
	if len(prose.Models) < 5 {
		t.Fatalf("expected >=5 frontier models, got %d", len(prose.Models))
	}

	cjk, err := EstimateTokens("这是一个完全离线运行的开发者工具箱，支持测试大模型提示词。", "claude")
	if err != nil {
		t.Fatalf("EstimateTokens cjk failed: %v", err)
	}
	if cjk.ContentProfile != "cjk-dense" || len(cjk.Models) != 2 {
		t.Fatalf("unexpected cjk/claude estimate: %+v", cjk)
	}

	if _, err := EstimateTokens("hello", "nonexistent-model-xyz"); err == nil {
		t.Fatal("expected error for unknown model filter")
	}
}

func itoaTest(n int) string {
	if n == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[i:])
}
