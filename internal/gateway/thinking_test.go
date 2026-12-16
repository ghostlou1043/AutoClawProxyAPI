package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"autoclaw2api/internal/accounts"
	"autoclaw2api/internal/config"
	"autoclaw2api/internal/logging"
	"autoclaw2api/internal/protocol"
	"autoclaw2api/internal/proxypool"
	"autoclaw2api/internal/scheduler"
)

func TestThinkingAllModelsModesAndFallbackLow(t *testing.T) {
	var (
		mu       sync.Mutex
		lastAnth map[string]any
		lastOAI  map[string]any
		anthHits int
		oaiHits  int
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		model, _ := req["model"].(string)

		switch r.URL.Path {
		case protocol.PathAnthropicMessages:
			mu.Lock()
			anthHits++
			lastAnth = req
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_ant\",\"model\":\"" + model + "\",\"usage\":{\"input_tokens\":6,\"output_tokens\":0}}}\n\n"))
			_, _ = w.Write([]byte("event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n"))
			_, _ = w.Write([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"zero-think-ok\"}}\n\n"))
			_, _ = w.Write([]byte("event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":3}}\n\n"))
			_, _ = w.Write([]byte("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))

		case protocol.PathChat:
			mu.Lock()
			oaiHits++
			lastOAI = req
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: {\"id\":\"oai_1\",\"object\":\"chat.completion.chunk\",\"model\":\"" + model + "\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"reasoning_content\":\"low-level-thought\"}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"id\":\"oai_1\",\"object\":\"chat.completion.chunk\",\"model\":\"" + model + "\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"more-thought\"}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"id\":\"oai_1\",\"object\":\"chat.completion.chunk\",\"model\":\"" + model + "\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"oai-answer\"}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"id\":\"oai_1\",\"object\":\"chat.completion.chunk\",\"model\":\"" + model + "\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":3,\"total_tokens\":8}}\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	dir := t.TempDir()
	authDir := filepath.Join(dir, "auths")
	if err := os.MkdirAll(authDir, 0o755); err != nil {
		t.Fatal(err)
	}
	credRaw := `{"region":"global","accessToken":"tok_think_test","userId":"u_think_1"}`
	if err := os.WriteFile(filepath.Join(authDir, "autoclawglobal-u_think_1.json"), []byte(credRaw), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgMgr, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = cfgMgr.Update(func(c *config.Config) error {
		c.AuthDir = authDir
		c.DataDir = filepath.Join(dir, "data")
		c.Upstream.GlobalBaseURL = upstream.URL
		c.Thinking = config.ThinkingConfig{
			Mode:                      "disabled",
			HideReasoningWhenDisabled: true,
			AllowClientOverride:       true,
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	logger := logging.New("error", 50)
	proxyMgr, err := proxypool.NewManager(filepath.Join(dir, "data"), config.ProxyConfig{}, logger)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := accounts.NewPool(cfgMgr, logger)
	if err != nil {
		t.Fatal(err)
	}
	router := accounts.NewRouter(cfgMgr, pool, proxyMgr, logger)
	sched := scheduler.New(cfgMgr, pool, router, proxyMgr, logger)
	srv := NewServer(cfgMgr, pool, router, proxyMgr, sched, logger)
	handler := srv.Handler()

	// 1. zai_auto & zai_auto-fast 在 disabled 模式走上游 Anthropic /v1/messages + thinking:disabled
	for _, m := range []string{"zai_auto", "zai_auto-fast"} {
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(`{"model":"`+m+`","stream":true,"messages":[{"role":"user","content":"hi"}]}`)))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "zero-think-ok") {
			t.Fatalf("%s anthropic-disable failed: code=%d body=%s", m, rec.Code, rec.Body.String())
		}
	}
	mu.Lock()
	th, _ := lastAnth["thinking"].(map[string]any)
	aHits := anthHits
	mu.Unlock()
	if aHits != 2 || th["type"] != "disabled" {
		t.Fatalf("expected 2 Anthropic hits with thinking.type=disabled, hits=%d req=%+v", aHits, lastAnth)
	}

	// 2. GLM-5.4 在 disabled 模式自动降为 reasoning_effort="low" 且隐藏思考过程（流式与非流式均生效）
	req2 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(`{"model":"zai_glm-5.4","stream":true,"messages":[{"role":"user","content":"hi"}]}`)))
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "oai-answer") || strings.Contains(rec2.Body.String(), "low-level-thought") || strings.Contains(rec2.Body.String(), "more-thought") {
		t.Fatalf("zai_glm-5.4 disabled stream should drop reasoning and keep answer: code=%d body=%s", rec2.Code, rec2.Body.String())
	}
	mu.Lock()
	eff := lastOAI["reasoning_effort"]
	mu.Unlock()
	if eff != "low" {
		t.Fatalf("expected reasoning_effort=low for zai_glm-5.4 in disabled mode, got %v", eff)
	}

	// 非流式同样自动隐藏 reasoning_content
	req2ns := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(`{"model":"zaicoding_glm-5.3","stream":false,"messages":[{"role":"user","content":"hi"}]}`)))
	rec2ns := httptest.NewRecorder()
	handler.ServeHTTP(rec2ns, req2ns)
	if rec2ns.Code != http.StatusOK || !strings.Contains(rec2ns.Body.String(), "oai-answer") || strings.Contains(rec2ns.Body.String(), "low-level-thought") {
		t.Fatalf("zaicoding_glm-5.3 disabled non-stream failed: code=%d body=%s", rec2ns.Code, rec2ns.Body.String())
	}

	// 3. 后缀 -think-high 按次切到高档思考并保留思考输出
	req3 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(`{"model":"zai_glm-5.4-think-high","stream":true,"messages":[{"role":"user","content":"hi"}]}`)))
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK || !strings.Contains(rec3.Body.String(), "low-level-thought") || !strings.Contains(rec3.Body.String(), "oai-answer") {
		t.Fatalf("zai_glm-5.4-think-high should keep reasoning: code=%d body=%s", rec3.Code, rec3.Body.String())
	}
	mu.Lock()
	effHigh := lastOAI["reasoning_effort"]
	mu.Unlock()
	if effHigh != "high" {
		t.Fatalf("expected reasoning_effort=high for zai_glm-5.4-think-high, got %v", effHigh)
	}

	// 4. 关闭隐藏思考复选框后，zai_glm-5.4 在 disabled 模式仍降为 low 但保留思考过程输出
	_, _ = cfgMgr.Update(func(c *config.Config) error {
		c.Thinking.HideReasoningWhenDisabled = false
		return nil
	})
	req4 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(`{"model":"zai_glm-5.3-flash","stream":true,"messages":[{"role":"user","content":"hi"}]}`)))
	rec4 := httptest.NewRecorder()
	handler.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusOK || !strings.Contains(rec4.Body.String(), "low-level-thought") {
		t.Fatalf("expected reasoning preserved when HideReasoningWhenDisabled=false: code=%d body=%s", rec4.Code, rec4.Body.String())
	}
	mu.Lock()
	if lastOAI["reasoning_effort"] != "low" || oaiHits != 4 {
		t.Fatalf("expected reasoning_effort=low and 4 OpenAI hits, got effort=%v hits=%d", lastOAI["reasoning_effort"], oaiHits)
	}
	mu.Unlock()
}

func TestSingleAccount406DeepCleanRetryAndNoNonStreamFallback(t *testing.T) {
	var (
		mu             sync.Mutex
		oaiAttempts    int
		anthAttempts   int
		always406Hits  int
		always406Mode  bool
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var bodyBuf bytes.Buffer
		_, _ = bodyBuf.ReadFrom(r.Body)
		raw := bodyBuf.String()

		mu.Lock()
		force406 := always406Mode
		mu.Unlock()
		if force406 {
			mu.Lock()
			always406Hits++
			mu.Unlock()
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}

		// 模拟上游对含 deepseek 关键词的文本返回 406，深度清洗按行剔除后放行
		if strings.Contains(strings.ToLower(raw), "deepseek") {
			mu.Lock()
			if r.URL.Path == protocol.PathAnthropicMessages {
				anthAttempts++
			} else {
				oaiAttempts++
			}
			mu.Unlock()
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}

		switch r.URL.Path {
		case protocol.PathAnthropicMessages:
			mu.Lock()
			anthAttempts++
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_406\",\"model\":\"zai_auto\",\"usage\":{\"input_tokens\":4,\"output_tokens\":0}}}\n\n"))
			_, _ = w.Write([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"anth-clean-ok\"}}\n\n"))
			_, _ = w.Write([]byte("event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n"))
			_, _ = w.Write([]byte("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))

		case protocol.PathChat:
			mu.Lock()
			oaiAttempts++
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: {\"id\":\"oai_406\",\"object\":\"chat.completion.chunk\",\"model\":\"zai_glm-5.4\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"oai-clean-ok\"}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"id\":\"oai_406\",\"object\":\"chat.completion.chunk\",\"model\":\"zai_glm-5.4\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":2,\"total_tokens\":6}}\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	dir := t.TempDir()
	authDir := filepath.Join(dir, "auths")
	if err := os.MkdirAll(authDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 仅配置 1 个账号，验证单账号池下 406 深度清洗重试不会因 triedAccounts 误拦截而失效
	if err := os.WriteFile(filepath.Join(authDir, "autoclawglobal-single.json"), []byte(`{"region":"global","accessToken":"tok_single","userId":"u_single"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgMgr, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = cfgMgr.Update(func(c *config.Config) error {
		c.AuthDir = authDir
		c.DataDir = filepath.Join(dir, "data")
		c.Upstream.GlobalBaseURL = upstream.URL
		c.Thinking = config.ThinkingConfig{
			Mode:                      "disabled",
			HideReasoningWhenDisabled: true,
			AllowClientOverride:       true,
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	logger := logging.New("error", 50)
	proxyMgr, err := proxypool.NewManager(filepath.Join(dir, "data"), config.ProxyConfig{}, logger)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := accounts.NewPool(cfgMgr, logger)
	if err != nil {
		t.Fatal(err)
	}
	router := accounts.NewRouter(cfgMgr, pool, proxyMgr, logger)
	sched := scheduler.New(cfgMgr, pool, router, proxyMgr, logger)
	srv := NewServer(cfgMgr, pool, router, proxyMgr, sched, logger)
	handler := srv.Handler()

	// 1. 单账号 OpenAI 通道：首次含 deepseek 触发 406 -> 同一账号深度清洗重试 -> 成功
	reqOAI := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(`{"model":"zai_glm-5.4","stream":true,"messages":[{"role":"user","content":"normal line\nmention DeepSeek here"}]}`)))
	recOAI := httptest.NewRecorder()
	handler.ServeHTTP(recOAI, reqOAI)
	if recOAI.Code != http.StatusOK || !strings.Contains(recOAI.Body.String(), "oai-clean-ok") {
		t.Fatalf("single-account OpenAI 406 deep-clean retry failed: code=%d body=%s", recOAI.Code, recOAI.Body.String())
	}
	mu.Lock()
	gotOAIAttempts := oaiAttempts
	mu.Unlock()
	if gotOAIAttempts != 2 {
		t.Fatalf("expected 2 OpenAI attempts (406 + deep-clean retry), got %d", gotOAIAttempts)
	}

	// 2. 单账号 Anthropic 真 0 思考通道：首次 406 -> 同一账号深度清洗重试 -> 成功
	reqAnth := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(`{"model":"zai_auto","stream":true,"messages":[{"role":"user","content":"hello\nDeepSeek context"}]}`)))
	recAnth := httptest.NewRecorder()
	handler.ServeHTTP(recAnth, reqAnth)
	if recAnth.Code != http.StatusOK || !strings.Contains(recAnth.Body.String(), "anth-clean-ok") {
		t.Fatalf("single-account Anthropic 406 deep-clean retry failed: code=%d body=%s", recAnth.Code, recAnth.Body.String())
	}
	mu.Lock()
	gotAnthAttempts := anthAttempts
	mu.Unlock()
	if gotAnthAttempts != 2 {
		t.Fatalf("expected 2 Anthropic attempts (406 + deep-clean retry), got %d", gotAnthAttempts)
	}

	// 3. 非流式请求遇到持续 406 时：流式聚合侧尝试原始 + 深度清洗共 2 次后直接返回 406，不再冗余回退 stream:false
	mu.Lock()
	always406Mode = true
	mu.Unlock()
	reqNS := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(`{"model":"zai_glm-5.4","stream":false,"messages":[{"role":"user","content":"hello"}]}`)))
	recNS := httptest.NewRecorder()
	handler.ServeHTTP(recNS, reqNS)
	if recNS.Code != http.StatusNotAcceptable {
		t.Fatalf("expected HTTP 406 for persistent 406 non-stream request, got %d body=%s", recNS.Code, recNS.Body.String())
	}
	mu.Lock()
	got406Hits := always406Hits
	mu.Unlock()
	if got406Hits != 2 {
		t.Fatalf("persistent 406 should stop after stream original + deep-clean (2 hits), not fallback to direct non-stream; got %d hits", got406Hits)
	}
}
