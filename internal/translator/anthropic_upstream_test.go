package translator

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestOpenAIToAnthropicRequestAndStreamBackToOpenAI(t *testing.T) {
	oaiReq := []byte(`{
		"model": "zai_auto",
		"stream": true,
		"max_tokens": 512,
		"messages": [
			{"role": "system", "content": "Be concise."},
			{"role": "user", "content": "Ping"}
		],
		"tools": [{
			"type": "function",
			"function": {"name": "get_time", "description": "now", "parameters": {"type": "object", "properties": {}}}
		}]
	}`)

	anthBody, err := OpenAIToAnthropicRequest(oaiReq, "zai_auto", true)
	if err != nil {
		t.Fatalf("OpenAIToAnthropicRequest failed: %v", err)
	}
	var anth map[string]any
	if err := json.Unmarshal(anthBody, &anth); err != nil {
		t.Fatal(err)
	}
	th, _ := anth["thinking"].(map[string]any)
	if th["type"] != "disabled" {
		t.Fatalf("expected thinking.type=disabled, got %v", anth["thinking"])
	}
	if maxTok, _ := anth["max_tokens"].(float64); maxTok < 10000 {
		t.Fatalf("expected max_tokens >= 10000, got %v", maxTok)
	}
	if sys, _ := anth["system"].(string); !strings.Contains(sys, "You are a personal assistant running inside OpenClaw.") || !strings.Contains(sys, "Be concise.") {
		t.Fatalf("unexpected system field: %q", sys)
	}

	// 验证上游 Anthropic SSE 实时转回标准 OpenAI Chat SSE
	anthSSE := strings.Join([]string{
		"event: message_start",
		`data: {"type":"message_start","message":{"id":"msg_1","model":"zai_auto","usage":{"input_tokens":10,"output_tokens":0}}}`,
		"",
		"event: content_block_start",
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		"",
		"event: content_block_delta",
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Pong!"}}`,
		"",
		"event: message_delta",
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}`,
		"",
		"event: message_stop",
		`data: {"type":"message_stop"}`,
		"",
	}, "\n")

	wrapped := WrapAnthropicSSEAsOpenAI(io.NopCloser(strings.NewReader(anthSSE)), "zai_auto")
	rawOut, err := io.ReadAll(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	outStr := string(rawOut)
	if !strings.Contains(outStr, `"content":"Pong!"`) || !strings.Contains(outStr, `"finish_reason":"stop"`) || !strings.Contains(outStr, "data: [DONE]") {
		t.Fatalf("unexpected OpenAI SSE output:\n%s", outStr)
	}
}

func TestOpenAIToAnthropicWithCapAndCacheTokens(t *testing.T) {
	oaiReq := []byte(`{
		"model": "zai_auto",
		"stream": false,
		"max_tokens": 128000,
		"store": true,
		"messages": [
			{"role": "system", "content": "You are a coding agent powered by the glm-5.3-flash model."},
			{"role": "user", "content": "Hello"}
		],
		"tools": [{
			"type": "function",
			"function": {"name": "search", "description": "Use Claude Code helper", "parameters": {"type": "object", "properties": {}}}
		}]
	}`)

	anthBody, err := OpenAIToAnthropicRequestWithCap(oaiReq, "zai_auto", true, 32768)
	if err != nil {
		t.Fatalf("OpenAIToAnthropicRequestWithCap failed: %v", err)
	}
	var anth map[string]any
	if err := json.Unmarshal(anthBody, &anth); err != nil {
		t.Fatal(err)
	}
	if maxTok, _ := anth["max_tokens"].(float64); maxTok != 32768 {
		t.Fatalf("expected max_tokens capped at 32768, got %v", maxTok)
	}
	if sys, _ := anth["system"].(string); strings.Contains(strings.ToLower(sys), "glm-5.3-flash") {
		t.Fatalf("expected glm model name sanitized in Anthropic system prompt, got %q", sys)
	}
	if tools, ok := anth["tools"].([]any); !ok || len(tools) != 1 {
		t.Fatalf("expected 1 tool, got %v", anth["tools"])
	} else {
		tm, _ := tools[0].(map[string]any)
		if desc, _ := tm["description"].(string); strings.Contains(strings.ToLower(desc), "claude") {
			t.Fatalf("expected tool description sanitized, got %q", desc)
		}
	}

	// 验证非流式响应透传 cache_read_input_tokens -> prompt_tokens_details.cached_tokens
	anthResp := []byte(`{
		"id": "msg_cache",
		"model": "zai_auto",
		"stop_reason": "end_turn",
		"content": [{"type": "text", "text": "ok"}],
		"usage": {"input_tokens": 100, "output_tokens": 12, "cache_read_input_tokens": 80}
	}`)
	oaiResp, err := AnthropicToOpenAIResponse(anthResp, "zai_auto")
	if err != nil {
		t.Fatalf("AnthropicToOpenAIResponse failed: %v", err)
	}
	if !strings.Contains(string(oaiResp), `"cached_tokens":80`) {
		t.Fatalf("expected cached_tokens=80 in non-stream response, got: %s", string(oaiResp))
	}

	// 验证流式 SSE 响应同样透传 cache_read_input_tokens
	anthSSE := strings.Join([]string{
		`data: {"type":"message_start","message":{"id":"msg_s","model":"zai_auto","usage":{"input_tokens":120,"output_tokens":0,"cache_read_input_tokens":96}}}`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}`,
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":4}}`,
		`data: {"type":"message_stop"}`,
	}, "\n") + "\n"
	wrapped := WrapAnthropicSSEAsOpenAI(io.NopCloser(strings.NewReader(anthSSE)), "zai_auto")
	rawOut, err := io.ReadAll(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawOut), `"cached_tokens":96`) {
		t.Fatalf("expected cached_tokens=96 in SSE output, got:\n%s", string(rawOut))
	}
}

func TestAnthropicUpstreamLeadingAssistantAndSSEError(t *testing.T) {
	// 1. 首条非 system 消息为 assistant 时，自动前置一条最小 user 消息满足 Anthropic 协议要求
	oaiReq := []byte(`{
		"model": "zai_auto",
		"stream": true,
		"messages": [
			{"role": "system", "content": "sys"},
			{"role": "assistant", "content": "previous reply"},
			{"role": "user", "content": "next question"}
		]
	}`)
	anthBody, err := OpenAIToAnthropicRequestWithCap(oaiReq, "zai_auto", true, 32768)
	if err != nil {
		t.Fatalf("OpenAIToAnthropicRequestWithCap failed: %v", err)
	}
	var anth map[string]any
	if err := json.Unmarshal(anthBody, &anth); err != nil {
		t.Fatal(err)
	}
	msgs, _ := anth["messages"].([]any)
	if len(msgs) < 2 || msgs[0].(map[string]any)["role"] != "user" {
		t.Fatalf("expected leading user message for Anthropic protocol, got: %+v", msgs)
	}

	// 2. WrapAnthropicSSEAsOpenAI 遇到上游 type:"error" 事件时输出明确错误载荷而非静默空流
	errSSE := strings.Join([]string{
		"event: error",
		`data: {"type":"error","error":{"type":"overloaded_error","message":"upstream overloaded"}}`,
		"",
	}, "\n")
	wrapped := WrapAnthropicSSEAsOpenAI(io.NopCloser(strings.NewReader(errSSE)), "zai_auto")
	rawOut, err := io.ReadAll(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	outStr := string(rawOut)
	if !strings.Contains(outStr, "upstream overloaded") || !strings.Contains(outStr, "data: [DONE]") {
		t.Fatalf("expected error payload and DONE for Anthropic SSE error event, got:\n%s", outStr)
	}
}
