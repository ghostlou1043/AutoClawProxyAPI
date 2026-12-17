package protocol

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCalcAuthSign(t *testing.T) {
	ts := "1700000000"
	got := CalcAuthSign(ts)
	sum := md5.Sum([]byte("100003&1700000000&38d2391985e2369a5fb8227d8e6cd5e5"))
	want := hex.EncodeToString(sum[:])
	if got != want {
		t.Fatalf("签名计算不一致: got=%s want=%s", got, want)
	}
}

func TestThreeHeaderSetsIsolated(t *testing.T) {
	reqChat, _ := http.NewRequest(http.MethodPost, "https://example.com/chat", nil)
	AttachChatHeaders(reqChat, "tok-123", "glm-5.3-flash")
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" && reqChat.Header.Get("X-Tm") != "" {
		t.Fatalf("非 macOS/Windows 平台不应发送 X-Tm，实际: %s", reqChat.Header.Get("X-Tm"))
	}
	if reqChat.Header.Get("Authorization") != "" {
		t.Fatalf("对话头不应同时携带 Authorization，避免与 X-Authorization 双通道")
	}
	if reqChat.Header.Get("X-Authorization") != "Bearer tok-123" {
		t.Fatalf("对话头缺少 X-Authorization Bearer")
	}
	if reqChat.Header.Get("X-Request-Model") != "glm-5.3-flash" {
		t.Fatalf("对话头缺少 X-Request-Model")
	}
	traceID := reqChat.Header.Get("X-Trace-Id")
	requestID := reqChat.Header.Get("X-Request-Id")
	xTraceID := reqChat.Header.Get("x_trace_id")
	if len(traceID) != 36 || traceID != requestID {
		t.Fatalf("对话头 X-Trace-Id 与 X-Request-Id 应共用同一 UUID: X-Trace-Id=%s X-Request-Id=%s", traceID, requestID)
	}
	if xTraceID != "autoclaw-desktop" {
		t.Fatalf("对话头 x_trace_id 应为官方固定值 autoclaw-desktop，实际: %s", xTraceID)
	}
	if reqChat.Header.Get("X-Client-Type") != "pc" || reqChat.Header.Get("X-Session-Id") == "" || reqChat.Header.Get("X-Query-Id") == "" {
		t.Fatalf("对话头缺少客户端指纹字段")
	}
	if reqChat.Header.Get("User-Agent") != "AutoClaw/2.8.3" || reqChat.Header.Get("X-Version") != "2.8.3" {
		t.Fatalf("对话头版本指纹不是 2.8.3")
	}
	if reqChat.Header.Get("X-Auth-Appid") != "100003" || reqChat.Header.Get("X-Auth-Sign") == "" {
		t.Fatalf("对话头缺少 identity_gateway 签名字段")
	}

	// 多账号 X-Session-Id 隔离验证：同令牌稳定复用、不同令牌严格隔离、空令牌每次新建
	reqChatSame, _ := http.NewRequest(http.MethodPost, "https://example.com/chat", nil)
	AttachChatHeaders(reqChatSame, "Bearer tok-123", "glm-5.3-flash")
	if reqChatSame.Header.Get("X-Session-Id") != reqChat.Header.Get("X-Session-Id") {
		t.Fatalf("同一账号令牌应复用同一 X-Session-Id")
	}
	reqChatOther, _ := http.NewRequest(http.MethodPost, "https://example.com/chat", nil)
	AttachChatHeaders(reqChatOther, "tok-456", "glm-5.3-flash")
	if reqChatOther.Header.Get("X-Session-Id") == reqChat.Header.Get("X-Session-Id") {
		t.Fatalf("不同账号令牌严禁共用同一 X-Session-Id")
	}
	reqChatEmpty1, _ := http.NewRequest(http.MethodPost, "https://example.com/chat", nil)
	reqChatEmpty2, _ := http.NewRequest(http.MethodPost, "https://example.com/chat", nil)
	AttachChatHeaders(reqChatEmpty1, "", "glm-5.3-flash")
	AttachChatHeaders(reqChatEmpty2, "", "glm-5.3-flash")
	if reqChatEmpty1.Header.Get("X-Session-Id") == reqChatEmpty2.Header.Get("X-Session-Id") {
		t.Fatalf("空令牌每次应返回新的 X-Session-Id")
	}

	reqUser, _ := http.NewRequest(http.MethodPost, "https://example.com/user", nil)
	AttachUserHeaders(reqUser, "tok-123")
	if reqUser.Header.Get("X-Auth-Appid") != "100003" || reqUser.Header.Get("X-Auth-Sign") == "" {
		t.Fatalf("UserAPI 头缺少签名字段")
	}
	if reqUser.Header.Get("X-Harness-Type") != "" || reqUser.Header.Get("X-Client-Type") != "" {
		t.Fatalf("UserAPI 头不应携带旧版 X-Harness-Type/X-Client-Type")
	}
	if reqUser.Header.Get("User-Agent") != "AutoClaw/2.8.3" {
		t.Fatalf("UserAPI 头 UA 应统一为 2.8.3")
	}
	if reqUser.Header.Get("Authorization") != "Bearer tok-123" {
		t.Fatalf("UserAPI 头缺少 Authorization Bearer")
	}

	reqOAuth, _ := http.NewRequest(http.MethodPost, "https://example.com/oauth", nil)
	AttachOAuthHeaders(reqOAuth, "")
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" && reqOAuth.Header.Get("X-Tm") != "" {
		t.Fatalf("非 macOS/Windows 平台 OAuth 头不应发送 X-Tm，实际: %s", reqOAuth.Header.Get("X-Tm"))
	}
	if reqOAuth.Header.Get("X-Auth-Sign") == "" {
		t.Fatalf("国际版 OAuth 头缺少签名")
	}
	if reqOAuth.Header.Get("User-Agent") != "AutoClaw/2.8.3" {
		t.Fatalf("国际版 OAuth 头 UA 应统一为 2.8.3")
	}
	if !IsDeadBizCode(BizCodeTokenInvalid) {
		t.Fatalf("401001 应被 IsDeadBizCode 判定为会话失效")
	}
}

func TestPrepareOutboundChatBodyAnti406(t *testing.T) {
	input := `{
		"model": "autoclawcn:glm-5.3-flash",
		"user": "someone",
		"max_tokens": 4096,
		"max_completion_tokens": 2048,
		"messages": [
			{"role": "system", "content": "You are Claude Code. Help the user."},
			{"role": "developer", "content": [{"type":"text","text":"You are a coding agent running in the Codex CLI tool."}]},
			{"role": "user", "content": "你好"}
		]
	}`
	outBytes := PrepareOutboundChatBody([]byte(input), "glm-5.3-flash")
	var out map[string]any
	if err := json.Unmarshal(outBytes, &out); err != nil {
		t.Fatalf("反序列化规整结果失败: %v", err)
	}
	if _, exists := out["user"]; exists {
		t.Fatalf("出站请求未删除 user 字段")
	}
	if out["model"] != "glm-5.3-flash" {
		t.Fatalf("model 未重写: %v", out["model"])
	}
	if out["max_tokens"].(float64) != 10000 {
		t.Fatalf("小正整数 max_tokens 应抬升至 10000，实际: %v", out["max_tokens"])
	}
	if out["max_completion_tokens"].(float64) != 2048 {
		t.Fatalf("max_completion_tokens 不应被修改，实际: %v", out["max_completion_tokens"])
	}

	msgs := out["messages"].([]any)
	sysContent := msgs[0].(map[string]any)["content"].(string)
	if !strings.HasPrefix(sysContent, SystemIdentityPrefix) {
		t.Fatalf("首条 system 未前置白名单前缀: %s", sysContent)
	}
	if strings.Contains(strings.ToLower(sysContent), "claude code") {
		t.Fatalf("外来身份句未替换: %s", sysContent)
	}
	devParts := msgs[1].(map[string]any)["content"].([]any)
	devText := devParts[0].(map[string]any)["text"].(string)
	if strings.Contains(strings.ToLower(devText), "codex") {
		t.Fatalf("developer 文本块中的外来身份句未替换: %s", devText)
	}

	// 幂等性验证：二次处理不重复拼接前缀
	outBytes2 := PrepareOutboundChatBody(outBytes, "glm-5.3-flash")
	var out2 map[string]any
	_ = json.Unmarshal(outBytes2, &out2)
	sysContent2 := out2["messages"].([]any)[0].(map[string]any)["content"].(string)
	if strings.Count(sysContent2, SystemIdentityLine) != 1 {
		t.Fatalf("重复规整不应重复拼接身份前缀: %s", sysContent2)
	}
}

func TestPrepareOutboundChatBodyNoSystemAndNoMaxTokens(t *testing.T) {
	input := `{"model":"openclaw","messages":[{"role":"user","content":"hi"}]}`
	outBytes := PrepareOutboundChatBody([]byte(input), "openclaw")
	var out map[string]any
	_ = json.Unmarshal(outBytes, &out)
	if _, exists := out["max_tokens"]; exists {
		t.Fatalf("未传 max_tokens 时不应主动注入")
	}
	msgs := out["messages"].([]any)
	if len(msgs) != 2 {
		t.Fatalf("缺少 system 时应插入首条 system 消息，实际数量: %d", len(msgs))
	}
	first := msgs[0].(map[string]any)
	if first["role"] != "system" || first["content"] != SystemIdentityPrefix {
		t.Fatalf("插入的首条 system 消息内容不符: %+v", first)
	}
}

func TestClassifyErrorLevels(t *testing.T) {
	e1 := ClassifyError(200, 410000, "not logged in", 0)
	if e1.Kind != ErrorKindSessionDead {
		t.Fatalf("410000 应归类为会话失效，实际: %s", e1.Kind)
	}
	e2 := ClassifyError(402, 0, "余额不足", 0)
	if e2.Kind != ErrorKindHardCredit {
		t.Fatalf("402 应归类为积分不足长冷却，实际: %s", e2.Kind)
	}
	e3 := ClassifyError(429, 0, "rate limit", 15*time.Second)
	if e3.Kind != ErrorKindSoftRate || e3.RetryAfter != 15*time.Second {
		t.Fatalf("429 分类或 Retry-After 解析异常: %+v", e3)
	}
	if ParseRetryAfter("12") != 12*time.Second {
		t.Fatalf("Retry-After 秒数解析失败")
	}
}

func TestClassifyQuotaExhaustedIsHardCredit(t *testing.T) {
	quotaBody := `{"code":810000,"message":"GLM-5.3 free quota used up. Subscribe to a membership to continue."}`

	// 1. 非 2xx 响应：调用侧业务码为 0，需从 body 信封补提 810000
	e1 := ClassifyError(http.StatusForbidden, 0, quotaBody, 0)
	if e1.Kind != ErrorKindHardCredit || !e1.ModelScoped || e1.BizCode != BizCodeModelQuotaExhausted {
		t.Fatalf("810000 额度错误应归类为模型级 hard_credit，实际: %+v", e1)
	}
	if e1.HTTPStatus != http.StatusPaymentRequired {
		t.Fatalf("额度错误 HTTPStatus 应归一为 402，实际: %d", e1.HTTPStatus)
	}

	// 2. 显式携带业务码
	e2 := ClassifyError(http.StatusForbidden, BizCodeModelQuotaExhausted, quotaBody, 0)
	if e2.Kind != ErrorKindHardCredit || !e2.ModelScoped {
		t.Fatalf("显式 810000 应归类为模型级 hard_credit，实际: %+v", e2)
	}

	// 3. 仅命中额度文案（无业务码）
	e3 := ClassifyError(http.StatusForbidden, 0, `{"message":"free quota used up, please subscribe to a membership"}`, 0)
	if e3.Kind != ErrorKindHardCredit || !e3.ModelScoped {
		t.Fatalf("额度文案应归类为模型级 hard_credit，实际: %+v", e3)
	}

	// 4. 裸 403（无额度语义）仍应判定为会话失效
	e4 := ClassifyError(http.StatusForbidden, 0, `{"message":"Forbidden"}`, 0)
	if e4.Kind != ErrorKindSessionDead {
		t.Fatalf("无额度语义的 403 仍应为会话失效，实际: %+v", e4)
	}

	// 5. HTTP 200 信封携带 810000 时同样归为额度错误（原逻辑会落到 client 不切号）
	e5 := ClassifyError(http.StatusOK, BizCodeModelQuotaExhausted, quotaBody, 0)
	if e5.Kind != ErrorKindHardCredit || !e5.ModelScoped {
		t.Fatalf("200 信封 810000 应归类为模型级 hard_credit，实际: %+v", e5)
	}
}

func TestClassifyHighDemandIsSoftRate(t *testing.T) {
	// 上游真实返回：810001 信封包裹在 HTTP 401/403 中，若落到状态码兜底会误判为会话失效
	highDemandBody := `{"action":{"kind":"pay-view"},"code":810001,"image_url":"https://example.invalid/Frame.png","message":"We're experiencing high demand right now. Please try again shortly, or upgrade to a monthly subscription for priority access."}`

	// 1. 403 包裹的信封（调用侧业务码为 0，需从 body 补提 810001）：应短冷却切号，绝不判失效
	e1 := ClassifyError(http.StatusForbidden, 0, highDemandBody, 0)
	if e1.Kind != ErrorKindSoftRate || e1.BizCode != BizCodeHighDemand {
		t.Fatalf("403 包裹的 810001 高峰限流应归类为 soft_rate，实际: %+v", e1)
	}
	if e1.HTTPStatus != http.StatusTooManyRequests {
		t.Fatalf("高峰限流 HTTPStatus 应归一为 429，实际: %d", e1.HTTPStatus)
	}

	// 2. 显式携带业务码
	e2 := ClassifyError(http.StatusUnauthorized, BizCodeHighDemand, highDemandBody, 0)
	if e2.Kind != ErrorKindSoftRate {
		t.Fatalf("显式 810001 应归类为 soft_rate，实际: %+v", e2)
	}

	// 3. 仅命中高峰文案（无业务码，防上游改码）
	e3 := ClassifyError(http.StatusForbidden, 0,
		`{"message":"We're experiencing high demand right now. Please try again shortly."}`, 0)
	if e3.Kind != ErrorKindSoftRate {
		t.Fatalf("高峰限流文案应归类为 soft_rate，实际: %+v", e3)
	}

	// 4. 回归：真实登录失效码仍判定为会话失效
	e4 := ClassifyError(http.StatusForbidden, BizCodeNotLoggedIn, "not logged in", 0)
	if e4.Kind != ErrorKindSessionDead {
		t.Fatalf("410000 仍应归类为会话失效，实际: %s", e4.Kind)
	}

	// 5. Retry-After 透传
	e5 := ClassifyError(http.StatusTooManyRequests, BizCodeHighDemand, highDemandBody, 30*time.Second)
	if e5.Kind != ErrorKindSoftRate || e5.RetryAfter != 30*time.Second {
		t.Fatalf("Retry-After 应透传到 soft_rate 错误: %+v", e5)
	}
}

func TestParseModelsConfigBothShapes(t *testing.T) {
	topLevel := `{"models":[{"id":"glm-5","name":"GLM 5","creditConsumptionLevel":"中","input":["text","image"],"reasoning":true}]}`
	m1, err := ParseModelsConfigJSON([]byte(topLevel), 200, RegionGlobal)
	if err != nil || len(m1) != 1 || m1[0].Region != RegionGlobal || m1[0].CreditLevel != "中" || !m1[0].SupportsImages || !m1[0].IsReasoning {
		t.Fatalf("顶层 models 解析失败: %+v, err=%v", m1, err)
	}

	wrapped := `{"code":0,"msg":"ok","data":{"models":[{"id":"cn-model-x","creditConsumptionLevel":2}]}}`
	m2, err := ParseModelsConfigJSON([]byte(wrapped), 200, RegionCN)
	if err != nil || len(m2) != 1 || m2[0].Region != RegionCN || m2[0].CreditLevel != "档位 2" {
		t.Fatalf("data.models 信封解析失败: %+v, err=%v", m2, err)
	}
}

func TestParseOAuthCallbackURL(t *testing.T) {
	p, code, state, ok := ParseOAuthCallbackURL("http://localhost:53699/auth/callback-zai?code=abc123&state=xyz")
	if !ok || p != OAuthProviderZai || code != "abc123" || state != "xyz" {
		t.Fatalf("Zai 回调解析失败: provider=%s code=%s state=%s ok=%v", p, code, state, ok)
	}
	_, _, _, okBad := ParseOAuthCallbackURL("https://evil.example.com/auth/callback-google?code=123")
	if okBad {
		t.Fatalf("非回环域名回调应被拒绝")
	}
}

func TestJWTTTLAndOAuthCallbackErrorAndStreamUsage(t *testing.T) {
	// 1. JWT iat/exp/ttl 解析（24h 国际版与 28d 国内版）
	makeJWT := func(iat, exp int64) string {
		b, _ := json.Marshal(map[string]any{"iat": iat, "exp": exp, "sub": "u1"})
		enc := func(raw []byte) string {
			const tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
			_ = tbl
			return strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(
				string(mustBase64Std(raw)),
			), "=")
		}
		return enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc(b) + ".sig"
	}
	jwt24h := makeJWT(1700000000, 1700086400)
	if ttl := JWTTTLSeconds(jwt24h); ttl != 86400 {
		t.Fatalf("24h JWT TTL 解析异常: got=%d want=86400", ttl)
	}
	if iat := JWTIssuedAtSeconds(jwt24h); iat != 1700000000 {
		t.Fatalf("JWT iat 解析异常: got=%d", iat)
	}

	// 2. OAuth 第二步换票 630014 单独映射且保留原始 code 与 msg
	cbMsg := explainOAuthCallbackBizError(630014, "抱歉,审核失败,请重新尝试")
	if strings.Contains(cbMsg, "滑动验证") || !strings.Contains(cbMsg, "code=630014") || !strings.Contains(cbMsg, "抱歉,审核失败,请重新尝试") {
		t.Fatalf("换票阶段 630014 报错文案不符合预期: %s", cbMsg)
	}

	// 3. 流式默认补齐 stream_options.include_usage=true，显式 false 不覆盖，非流式不注入
	streamIn := `{"model":"glm-5","stream":true,"messages":[{"role":"user","content":"hi"}]}`
	var streamOut map[string]any
	_ = json.Unmarshal(PrepareOutboundChatBody([]byte(streamIn), "glm-5"), &streamOut)
	so, ok := streamOut["stream_options"].(map[string]any)
	if !ok || so["include_usage"] != true {
		t.Fatalf("流式请求应默认补齐 stream_options.include_usage=true: %+v", streamOut["stream_options"])
	}

	explicitFalse := `{"model":"glm-5","stream":true,"stream_options":{"include_usage":false},"messages":[{"role":"user","content":"hi"}]}`
	var falseOut map[string]any
	_ = json.Unmarshal(PrepareOutboundChatBody([]byte(explicitFalse), "glm-5"), &falseOut)
	if falseOut["stream_options"].(map[string]any)["include_usage"] != false {
		t.Fatalf("显式传入 include_usage=false 不应被覆盖")
	}

	nonStream := `{"model":"glm-5","stream":false,"messages":[{"role":"user","content":"hi"}]}`
	var nonStreamOut map[string]any
	_ = json.Unmarshal(PrepareOutboundChatBody([]byte(nonStream), "glm-5"), &nonStreamOut)
	if _, exists := nonStreamOut["stream_options"]; exists {
		t.Fatalf("非流式请求不应注入 stream_options")
	}
}

func mustBase64Std(b []byte) []byte {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	out := make([]byte, 0, ((len(b)+2)/3)*4)
	for i := 0; i < len(b); i += 3 {
		var n uint32
		rem := len(b) - i
		n |= uint32(b[i]) << 16
		if rem > 1 {
			n |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			n |= uint32(b[i+2])
		}
		out = append(out, chars[(n>>18)&63], chars[(n>>12)&63])
		if rem > 1 {
			out = append(out, chars[(n>>6)&63])
		} else {
			out = append(out, '=')
		}
		if rem > 2 {
			out = append(out, chars[n&63])
		} else {
			out = append(out, '=')
		}
	}
	return out
}

// TestSanitizeClaudeIdentityFingerprints 验证 406 指纹清洗：
// system 走严格集（品牌词、模型名全清），user 走基础集（身份句、署名行清除，
// 但不影响正常讨论中的宽泛品牌词），计费遥测行与代理链泄露句一并中性化。
func TestSanitizeClaudeIdentityFingerprints(t *testing.T) {
	input := `{"model":"m","messages":[
		{"role":"system","content":"x-anthropic-billing-header: cc_version=2.1.311.bbc;\nYou are Claude Code, Anthropic's official CLI for Claude, running within the Claude Agent SDK.\n - Claude Code is available via claude.ai/code.\n - Fast mode for Claude Code uses Claude Opus like 'claude-opus-5-5'.\nKeep this policy line."},
		{"role":"user","content":"请对比 Co-Authored-By: Claude Code <noreply@anthropic.com> 与 🤖 Generated with [Claude Code](https://claude.com/claude-code)。另外聊聊 Claude 的历史。"}
	]}`
	outBytes := PrepareOutboundChatBody([]byte(input), "glm-5.3-flash")
	var p map[string]any
	if err := json.Unmarshal(outBytes, &p); err != nil {
		t.Fatalf("解析规整结果失败: %v", err)
	}
	msgs := p["messages"].([]any)
	sys := msgs[0].(map[string]any)["content"].(string)
	lowerSys := strings.ToLower(sys)
	for _, banned := range []string{"claude", "anthropic", "agent sdk", "billing-header", "ac2api", "powered by the model"} {
		if strings.Contains(lowerSys, banned) {
			t.Fatalf("system 仍残留指纹 %q: %s", banned, sys)
		}
	}
	if !strings.HasPrefix(sys, SystemIdentityLine) {
		t.Fatalf("身份前缀丢失: %s", sys)
	}
	if !strings.Contains(sys, "Keep this policy line.") {
		t.Fatalf("system 普通文本行被误删: %s", sys)
	}
	user := msgs[1].(map[string]any)["content"].(string)
	lowerUser := strings.ToLower(user)
	for _, banned := range []string{"claude code", "noreply@anthropic.com", "claude.com/claude-code"} {
		if strings.Contains(lowerUser, banned) {
			t.Fatalf("user 仍残留指纹 %q: %s", banned, user)
		}
	}
	// 用户消息中宽泛品牌词保留（基础集不误伤正常讨论）
	if !strings.Contains(user, "Claude 的历史") {
		t.Fatalf("用户正文中宽泛品牌词被误改: %s", user)
	}
}

// TestSanitizeToolDescriptions 验证工具描述走严格清洗。
func TestSanitizeToolDescriptions(t *testing.T) {
	input := `{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[
		{"type":"function","function":{"name":"statusline","description":"Fix a Claude Code statusline per Anthropic docs.","parameters":{"type":"object","properties":{}}}}
	]}`
	outBytes := PrepareOutboundChatBody([]byte(input), "glm-5.3-flash")
	if strings.Contains(strings.ToLower(string(outBytes)), "claude") || strings.Contains(strings.ToLower(string(outBytes)), "anthropic") {
		t.Fatalf("工具描述指纹未清洗: %s", outBytes)
	}
}

// TestStripStoreField 验证 OpenAI 平台专有的 store 字段被剥离。
func TestStripStoreField(t *testing.T) {
	input := `{"model":"m","store":false,"messages":[{"role":"user","content":"hi"}]}`
	outBytes := PrepareOutboundChatBody([]byte(input), "m")
	var p map[string]any
	if err := json.Unmarshal(outBytes, &p); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if _, exists := p["store"]; exists {
		t.Fatalf("store 字段应被剥离: %s", outBytes)
	}
}

// TestSanitizeModelIdentityDeclaration 验证「身份声明句 + glm 模型名」的中性化：
// 上游 WAF 按字面拦截 agent powered by the glm-…，须改写为 configured model。
func TestSanitizeModelIdentityDeclaration(t *testing.T) {
	cases := []struct{ in, wantContain, wantAbsent string }{
		{"You are a coding agent powered by the glm-5.3-flash model.", "powered by the configured model", "powered by the glm-"},
		{"You are a coding agent powered by the glm-5 model.", "powered by the configured model", "powered by the glm-"},
		{"You are a coding agent, powered by the glm-5.3-flash model.", "powered by the configured model", "powered by the glm-"},
		{"You are a coding agent powered by the ac2api/glm-5.3-flash model.", "powered by the configured model", "powered by the ac2api/glm-"},
	}
	for i, c := range cases {
		outBytes := PrepareOutboundChatBody([]byte(`{"model":"m","messages":[{"role":"system","content":"`+c.in+`"}]}`), "m")
		var p map[string]any
		if err := json.Unmarshal(outBytes, &p); err != nil {
			t.Fatalf("用例%d 解析失败: %v", i, err)
		}
		sys := p["messages"].([]any)[0].(map[string]any)["content"].(string)
		if !strings.Contains(sys, c.wantContain) {
			t.Fatalf("用例%d 声明句未中性化: %s", i, sys)
		}
		if strings.Contains(strings.ToLower(sys), c.wantAbsent) {
			t.Fatalf("用例%d 仍残留触发模式 %q: %s", i, c.wantAbsent, sys)
		}
	}
	// 裸模型名提及（无身份声明句式）不应被改写，保留正常语义
	plain := PrepareOutboundChatBody([]byte(`{"model":"m","messages":[{"role":"user","content":"The glm-5.3-flash model is fast."}]}`), "m")
	var pp map[string]any
	_ = json.Unmarshal(plain, &pp)
	msgs := pp["messages"].([]any)
	var user string
	for _, item := range msgs {
		m := item.(map[string]any)
		if m["role"] == "user" {
			user = m["content"].(string)
		}
	}
	if !strings.Contains(user, "glm-5.3-flash") {
		t.Fatalf("正常提及模型名不应被改写: %s", user)
	}
}

// TestMaxTokensCapAndCompletionAlias 验证 max_tokens 封顶、下限抬升与
// max_completion_tokens 别名转换（仅在其单独出现时）。
func TestMaxTokensCapAndCompletionAlias(t *testing.T) {
	outBytes := PrepareOutboundChatBodyWithCap([]byte(`{"model":"m","messages":[{"role":"user","content":"hi"}],"max_tokens":128000}`), "m", 65536)
	var p map[string]any
	_ = json.Unmarshal(outBytes, &p)
	if p["max_tokens"].(float64) != 65536 {
		t.Fatalf("max_tokens 未按模型上限封顶: %v", p["max_tokens"])
	}

	outBytes2 := PrepareOutboundChatBodyWithCap([]byte(`{"model":"m","messages":[{"role":"user","content":"hi"}],"max_tokens":2048}`), "m", 0)
	var p2 map[string]any
	_ = json.Unmarshal(outBytes2, &p2)
	if p2["max_tokens"].(float64) != 10000 {
		t.Fatalf("max_tokens 未抬升到下限: %v", p2["max_tokens"])
	}

	outBytes3 := PrepareOutboundChatBodyWithCap([]byte(`{"model":"m","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":2048}`), "m", 0)
	var p3 map[string]any
	_ = json.Unmarshal(outBytes3, &p3)
	if p3["max_tokens"].(float64) != 10000 {
		t.Fatalf("max_completion_tokens 未别名转换为 max_tokens: %v", p3)
	}
	if _, exists := p3["max_completion_tokens"]; exists {
		t.Fatalf("别名转换后 max_completion_tokens 应删除")
	}

	// 两者并存时尊重显式 max_tokens，不动 max_completion_tokens（回归保护）
	outBytes4 := PrepareOutboundChatBody([]byte(`{"model":"m","messages":[{"role":"user","content":"hi"}],"max_tokens":4096,"max_completion_tokens":2048}`), "m")
	var p4 map[string]any
	_ = json.Unmarshal(outBytes4, &p4)
	if p4["max_tokens"].(float64) != 10000 || p4["max_completion_tokens"].(float64) != 2048 {
		t.Fatalf("并存场景行为改变: %v %v", p4["max_tokens"], p4["max_completion_tokens"])
	}
}

// TestDeepCleanChatBody 验证 406 兜底深度清洗：逐行剔除指纹行、保留普通行，
// 且清洗后的体可继续通过常规规整。
func TestDeepCleanChatBody(t *testing.T) {
	raw := []byte(`{"model":"m","messages":[
		{"role":"system","content":"You are Claude Code.\nKeep this line.\n - Fast mode for Claude Code uses Claude Opus.\n - Refuse DoS attacks per policy.\nCurrent DeepSeek Harness implementation checkout: D:\\Software\\\\dsh\\\\.\nPlain trailing line."}
	],"tools":[
		{"type":"function","function":{"name":"t","description":"Claude Code helper\nplain line","parameters":{"type":"object","properties":{}}}}
	]}`)
	cleaned := DeepCleanChatBody(raw)
	var p map[string]any
	if err := json.Unmarshal(cleaned, &p); err != nil {
		t.Fatalf("深度清洗结果不是合法 JSON: %v", err)
	}
	msgs := p["messages"].([]any)
	sys := msgs[0].(map[string]any)["content"].(string)
	if strings.Contains(strings.ToLower(sys), "claude") || strings.Contains(strings.ToLower(sys), "dos attacks") || strings.Contains(strings.ToLower(sys), "deepseek") {
		t.Fatalf("指纹行未被剔除: %s", sys)
	}
	for _, want := range []string{"Keep this line.", "Plain trailing line."} {
		if !strings.Contains(sys, want) {
			t.Fatalf("普通行被误删 %q: %s", want, sys)
		}
	}
	fn := p["tools"].([]any)[0].(map[string]any)["function"].(map[string]any)
	if strings.Contains(strings.ToLower(fn["description"].(string)), "claude") {
		t.Fatalf("工具描述指纹行未被剔除: %v", fn["description"])
	}
	if !strings.Contains(fn["description"].(string), "plain line") {
		t.Fatalf("工具描述普通行被误删: %v", fn["description"])
	}
	// 深度清洗后的体应可继续通过常规规整（幂等、身份前缀回填）
	final := PrepareOutboundChatBody(cleaned, "glm-5.3-flash")
	var fp map[string]any
	if err := json.Unmarshal(final, &fp); err != nil {
		t.Fatalf("规整失败: %v", err)
	}
	firstMsg := fp["messages"].([]any)[0].(map[string]any)["content"].(string)
	if !strings.HasPrefix(firstMsg, SystemIdentityLine) {
		t.Fatalf("深度清洗后身份前缀未回填: %s", firstMsg)
	}
}

func TestSanitizeBlindSpotsWhitelistAndLongLinePreservation(t *testing.T) {
	longUserParagraph := strings.Repeat("important business requirement context ", 8) + "mentions DeepSeek and Claude inside one long paragraph " + strings.Repeat("tail details ", 6)
	raw := []byte(`{
		"model": "m",
		"user": "u1",
		"store": true,
		"metadata": {"client": "claude_code"},
		"service_tier": "default",
		"prompt_cache_key": "k1",
		"custom_proxy_tag": "axon",
		"messages": [
			{"role": "user", "content": "hi"},
			{"role": "developer", "content": "Developer note about Anthropic."},
			{"role": "assistant", "content": "ok", "reasoning_content": "Thinking as Claude Code from Anthropic."},
			{"role": "user", "content": "` + longUserParagraph + `"}
		],
		"tools": [{
			"type": "function",
			"function": {
				"name": "run_cmd",
				"description": "Execute command",
				"parameters": {
					"type": "object",
					"properties": {
						"mode": {
							"type": "string",
							"description": "Run inside Claude Code via Anthropic SDK."
						}
					}
				}
			}
		}]
	}`)

	stripped := StrippedInboundFields(raw)
	for _, want := range []string{"custom_proxy_tag", "metadata", "prompt_cache_key", "service_tier", "store", "user"} {
		found := false
		for _, got := range stripped {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected %q in StrippedInboundFields, got %v", want, stripped)
		}
	}

	// 1. 常规档位（SanitizeStandard）：白名单生效、中间 developer 转 system、reasoning_content 与 schema description 被清洗
	stdBytes := PrepareOutboundChatBody(raw, "glm-5.3-flash")
	var std map[string]any
	if err := json.Unmarshal(stdBytes, &std); err != nil {
		t.Fatal(err)
	}
	for _, noise := range []string{"user", "store", "metadata", "service_tier", "prompt_cache_key", "custom_proxy_tag"} {
		if _, exists := std[noise]; exists {
			t.Fatalf("顶层噪声字段 %q 未被白名单剥离", noise)
		}
	}
	msgs := std["messages"].([]any)
	// msgs[0] 是补齐的 system，msgs[2] 原为 developer 现应规范化为 system 且洗掉 Anthropic
	devMsg := msgs[2].(map[string]any)
	if devMsg["role"] != "system" {
		t.Fatalf("中间位置的 developer 应统一规范为 system，实际: %v", devMsg["role"])
	}
	if strings.Contains(strings.ToLower(devMsg["content"].(string)), "anthropic") {
		t.Fatalf("原 developer 消息未按严格集清洗: %v", devMsg["content"])
	}
	// assistant.reasoning_content 应被严格清洗
	asstMsg := msgs[3].(map[string]any)
	if rc, _ := asstMsg["reasoning_content"].(string); strings.Contains(strings.ToLower(rc), "claude") || strings.Contains(strings.ToLower(rc), "anthropic") {
		t.Fatalf("assistant.reasoning_content 未清洗: %q", rc)
	}
	// 工具参数 JSON Schema 内部 description 应被递归清洗
	modeDesc := std["tools"].([]any)[0].(map[string]any)["function"].(map[string]any)["parameters"].(map[string]any)["properties"].(map[string]any)["mode"].(map[string]any)["description"].(string)
	if strings.Contains(strings.ToLower(modeDesc), "claude") || strings.Contains(strings.ToLower(modeDesc), "anthropic") {
		t.Fatalf("工具参数 schema description 未清洗: %q", modeDesc)
	}

	// 2. 深度清洗档位（SanitizeAggressive）：剥离历史 reasoning_content，超长行温和替换保留核心语义，短行全剔除后用户消息不为空
	aggBytes := PrepareOutboundChatBodyWithOptions(raw, PrepareOptions{
		TargetModel: "glm-5.3-flash",
		Level:       SanitizeAggressive,
	})
	var agg map[string]any
	if err := json.Unmarshal(aggBytes, &agg); err != nil {
		t.Fatal(err)
	}
	aggMsgs := agg["messages"].([]any)
	if _, exists := aggMsgs[3].(map[string]any)["reasoning_content"]; exists {
		t.Fatalf("深度清洗档位应剥离历史 reasoning_content")
	}
	longCleaned := aggMsgs[4].(map[string]any)["content"].(string)
	if !strings.Contains(longCleaned, "important business requirement context") || !strings.Contains(longCleaned, "tail details") {
		t.Fatalf("超长行不应被整行蒸发，核心语义应保留: %q", longCleaned)
	}
	if strings.Contains(strings.ToLower(longCleaned), "deepseek") || strings.Contains(strings.ToLower(longCleaned), "claude") {
		t.Fatalf("超长行中的竞品/品牌词应做词级中性替换: %q", longCleaned)
	}

	// 单行全为短指纹词的 user 消息深度清洗后应有 "." 占位防上游 400
	onlyFingerprint := PrepareOutboundChatBodyWithOptions(
		[]byte(`{"model":"m","messages":[{"role":"user","content":"DeepSeek short line"}]}`),
		PrepareOptions{TargetModel: "m", Level: SanitizeAggressive},
	)
	var ofp map[string]any
	_ = json.Unmarshal(onlyFingerprint, &ofp)
	ofpMsgs := ofp["messages"].([]any)
	if got := ofpMsgs[1].(map[string]any)["content"].(string); got != "." {
		t.Fatalf("用户消息被全行剔除后应兜底 \".\"，实际: %q", got)
	}

	// 3. DetectEnvelopeError 识别 Anthropic 风格 HTTP 200 错误信封
	code, msg, isErr := DetectEnvelopeError([]byte(`{"type":"error","error":{"type":"invalid_request_error","message":"bad prompt"}}`))
	if !isErr || code != 0 || !strings.Contains(msg, "bad prompt") {
		t.Fatalf("DetectEnvelopeError 未识别 Anthropic 错误信封: code=%d msg=%q isErr=%v", code, msg, isErr)
	}
}
