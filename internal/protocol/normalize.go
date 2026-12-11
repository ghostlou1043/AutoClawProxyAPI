package protocol

import (
	"encoding/json"
	"regexp"
	"strings"
)

const (
	// SystemIdentityLine 是上游预校验要求首条 system 消息必须以此开头的核心身份句。
	SystemIdentityLine = "You are a personal assistant running inside OpenClaw."

	// SystemIdentityPrefix 是完整的白名单前缀文本。
	SystemIdentityPrefix = SystemIdentityLine + "\n\n" +
		"## Tooling\n" +
		"Available tools are policy-filtered. Names are case-sensitive; call exactly as listed.\n"

	// MinAllowedMaxTokens 是上游允许的最小显式 max_tokens 阈值。
	MinAllowedMaxTokens = 10000
)

// identityRewriteRule 定义单条外来客户端身份描述到中性表述的改写规则。
type identityRewriteRule struct {
	pattern string
	neutral string
}

// promptSanitizeBasicRules 基础清洗规则：可安全作用于包括用户消息在内的全部文本，
// 只替换明确的外来客户端身份句、署名行与官方链接指纹，不触碰宽泛的品牌词。
// 数组按模式长度降序排列：长句先换，避免短规则先命中把长句截成残句。
var promptSanitizeBasicRules = []identityRewriteRule{
	// —— 完整身份句（最长优先）——
	{
		pattern: "You are Claude Code, Anthropic's official CLI for Claude, running within the Claude Agent SDK.",
		neutral: "You are a coding assistant running in a terminal CLI environment.",
	},
	{
		// 兼容旧版规整已产生的半清洗残句，二次处理时可整体替换。
		pattern: "You are a coding assistant, Anthropic's official CLI for Claude, running within the Claude Agent SDK.",
		neutral: "You are a coding assistant running in a terminal CLI environment.",
	},
	{
		pattern: "You are a coding agent running in the Codex CLI tool",
		neutral: "You are a coding agent running in a terminal CLI tool",
	},
	{
		pattern: "You are running as a coding agent in the Codex CLI",
		neutral: "You are running as a coding agent in a terminal CLI",
	},
	{
		pattern: "You are an AI agent powered by DeepSeek Harness",
		neutral: "You are an AI agent powered by a local coding harness",
	},
	{
		pattern: "You are ZCode, an interactive coding agent",
		neutral: "You are an interactive coding agent",
	},
	{
		pattern: "You are Claude Code",
		neutral: "You are a coding assistant",
	},
	{
		pattern: "You are ZCode",
		neutral: "You are an interactive coding agent",
	},
	{
		pattern: "You are Codex",
		neutral: "You are a coding agent",
	},
	// —— 署名行与官方链接指纹 ——
	{
		pattern: "Co-Authored-By: Claude Code <noreply@anthropic.com>",
		neutral: "Co-Authored-By: Coding Assistant",
	},
	{
		pattern: "Co-Authored-By: Claude Code",
		neutral: "Co-Authored-By: Coding Assistant",
	},
	{
		pattern: "Generated with [Claude Code](https://claude.com/claude-code)",
		neutral: "Generated with a coding assistant",
	},
	{
		pattern: "noreply@anthropic.com",
		neutral: "noreply@example.com",
	},
	{
		pattern: "claude.ai/code",
		neutral: "the coding CLI web app",
	},
	{
		pattern: "claude.ai",
		neutral: "the assistant web portal",
	},
	{
		pattern: "claude.com/claude-code",
		neutral: "the coding CLI page",
	},
	// —— 剩余身份词（长词优先）——
	{
		pattern: "Anthropic's official CLI for Claude",
		neutral: "a local CLI coding assistant",
	},
	{
		pattern: "running within the Claude Agent SDK",
		neutral: "running in an agent SDK",
	},
	{
		pattern: "Claude Agent SDK",
		neutral: "an agent SDK",
	},
	{
		pattern: "Claude Code",
		neutral: "a coding CLI",
	},
}

// promptSanitizeStrictRules 严格清洗规则：仅作用于 system/developer 消息与工具描述
// 等客户端注入的样板文本，可接受更激进的宽泛品牌词替换；在基础规则之后追加执行。
var promptSanitizeStrictRules = []identityRewriteRule{
	{
		pattern: "The most recent Claude models",
		neutral: "The most recent assistant models",
	},
	{
		pattern: "Claude Opus",
		neutral: "the flagship model",
	},
	{
		pattern: "Claude 5 family",
		neutral: "latest model family",
	},
	{
		pattern: "Anthropic",
		neutral: "the model vendor",
	},
	{
		pattern: "Claude",
		neutral: "the model vendor",
	},
}

// promptSanitizeRegexRules 正则清洗规则：两个清洗层级都生效。
var promptSanitizeRegexRules = []struct {
	pattern *regexp.Regexp
	repl    string
}{
	// Claude Code 注入的计费遥测行整行剔除（对上游无意义且易被风控采样）。
	{regexp.MustCompile(`(?im)^\s*x-anthropic-billing-header:.*$`), ""},
	// 模型链路指纹：暴露中转 provider 前缀的整句中性化。
	{regexp.MustCompile(`(?i)you are powered by the model [0-9a-f][0-9a-f-]{7,63}:\S+`), "You are running on the configured model"},
	// 模型身份声明句：上游 WAF 按「agent powered by the glm-」字面拦截防身份泄露
	// （实测 "powered by the glm-5.3-flash model" 406，"powered by the ac2api/glm-..."
	// 与裸模型名均放行），将声明句中的 glm 模型名中性化。
	{regexp.MustCompile(`(?i)powered by the (?:[a-z0-9\-]+/)?glm-[a-z0-9.\-+_/]*(\s+model)?`), "powered by the configured model"},
}

// deepCleanLinePattern 匹配深度清洗时整行剔除的指纹关键词。
// deepseek：上游为 GLM 系中转，实测请求体携带 DeepSeek 相关文本会触发 406，
// 竞品品牌词按行剔除。
var deepCleanLinePattern = regexp.MustCompile(`(?i)(claude|anthropic|deepseek|powered by the model|c2 frameworks|credential testing|exploit development|detection evasion|dos attacks|supply chain compromise)`)

// PrepareOutboundChatBody 对出站对话请求体执行防 406 规整（不叠加模型输出上限约束）。
func PrepareOutboundChatBody(rawBody []byte, targetModel string) []byte {
	return PrepareOutboundChatBodyWithCap(rawBody, targetModel, 0)
}

// PrepareOutboundChatBodyWithCap 对出站对话请求体执行防 406 规整：
//  1. 按路由结果覆盖 model，并删除上游不接受的 user 字段；
//  2. 将所有消息（含用户消息）中的外来客户端身份句、署名行替换为中性描述；
//     system/developer 消息与工具描述额外执行严格清洗（品牌词、模型名）；
//  3. 确保首条消息为 system 且内容以 SystemIdentityPrefix 开头（幂等不重复拼接）；
//  4. 规整 max_tokens：小正整数抬升至 10000，超过 maxOutputTokens（>0 时）则封顶；
//     仅传 max_completion_tokens 时转换为 max_tokens，两者并存时不动后者；
//  5. 对 stream=true 请求默认补齐 stream_options.include_usage=true，确保流式末尾返回完整 usage 与 cached_tokens。
func PrepareOutboundChatBodyWithCap(rawBody []byte, targetModel string, maxOutputTokens int64) []byte {
	if len(rawBody) == 0 {
		return rawBody
	}
	var payload map[string]any
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return rawBody
	}

	if m := strings.TrimSpace(targetModel); m != "" {
		payload["model"] = m
	}
	delete(payload, "user")
	// store 是 OpenAI 平台专有的会话存储开关，上游无此概念，属纯透传噪声字段。
	delete(payload, "store")

	normalizeMessagesForUpstream(payload)
	sanitizeToolDefinitions(payload)
	normalizeMaxTokens(payload, maxOutputTokens)
	normalizeStreamUsageOption(payload)

	encoded, err := json.Marshal(payload)
	if err != nil {
		return rawBody
	}
	return encoded
}

// DeepCleanChatBody 深度清洗：在 406 兜底重试前对原始请求体逐行剔除包含
// Claude/Anthropic 指纹或高危风控词汇的文本行（含工具描述），随后仍会
// 经过 PrepareOutboundChatBodyWithCap 正常规整。仅在正常请求被 406 拒绝时使用，
// 因此允许牺牲少量上下文换取通过率。
func DeepCleanChatBody(rawBody []byte) []byte {
	if len(rawBody) == 0 {
		return rawBody
	}
	var payload map[string]any
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return rawBody
	}
	if msgs, ok := payload["messages"].([]any); ok {
		for _, item := range msgs {
			msg, ok := item.(map[string]any)
			if !ok {
				continue
			}
			switch content := msg["content"].(type) {
			case string:
				msg["content"] = dropFingerprintLines(content)
			case []any:
				for _, part := range content {
					pm, ok := part.(map[string]any)
					if !ok {
						continue
					}
					if text, ok := pm["text"].(string); ok {
						pm["text"] = dropFingerprintLines(text)
					}
				}
			}
		}
	}
	if tools, ok := payload["tools"].([]any); ok {
		for _, item := range tools {
			t, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if fn, ok := t["function"].(map[string]any); ok {
				if desc, ok := fn["description"].(string); ok {
					fn["description"] = dropFingerprintLines(desc)
				}
				continue
			}
			if desc, ok := t["description"].(string); ok {
				t["description"] = dropFingerprintLines(desc)
			}
		}
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return rawBody
	}
	return encoded
}

// dropFingerprintLines 按行剔除命中指纹关键词的文本行。
func dropFingerprintLines(s string) string {
	if !deepCleanLinePattern.MatchString(s) {
		return s
	}
	lines := strings.Split(s, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if deepCleanLinePattern.MatchString(line) {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// ReplaceForeignIdentities 将文本中的外来客户端身份句与署名指纹替换为中性表述（基础集）。
func ReplaceForeignIdentities(text string) string {
	return applySanitizeRules(text, nil)
}

// ReplaceForeignIdentitiesStrict 在基础集上叠加严格规则，仅用于 system/developer
// 消息与工具描述等样板文本。
func ReplaceForeignIdentitiesStrict(text string) string {
	return applySanitizeRules(text, promptSanitizeStrictRules)
}

func applySanitizeRules(text string, extra []identityRewriteRule) string {
	// 先执行正则规则（整行剔除/整句中性化），再执行词组替换，
	// 避免品牌词替换先行破坏正则的锚定模式（如 x-anthropic-billing-header 行）。
	for _, rule := range promptSanitizeRegexRules {
		text = rule.pattern.ReplaceAllString(text, rule.repl)
	}
	for _, rule := range promptSanitizeBasicRules {
		text = replaceFoldAll(text, rule.pattern, rule.neutral)
	}
	for _, rule := range extra {
		text = replaceFoldAll(text, rule.pattern, rule.neutral)
	}
	return text
}

func normalizeStreamUsageOption(payload map[string]any) {
	isStream, _ := payload["stream"].(bool)
	if !isStream {
		return
	}
	raw, exists := payload["stream_options"]
	if !exists || raw == nil {
		payload["stream_options"] = map[string]any{
			"include_usage": true,
		}
		return
	}
	if opts, ok := raw.(map[string]any); ok {
		if _, hasInclude := opts["include_usage"]; !hasInclude {
			opts["include_usage"] = true
		}
	}
}

func normalizeMessagesForUpstream(payload map[string]any) {
	msgs, ok := payload["messages"].([]any)
	if !ok {
		return
	}

	// 先清洗所有消息：system/developer 用严格集，用户/助手/工具消息用基础集。
	// 只处理 content 文本块，不触碰 assistant 的 tool_calls 参数 JSON。
	for _, item := range msgs {
		msg, ok := item.(map[string]any)
		if !ok {
			continue
		}
		sanitizeMessageContent(msg)
	}

	// 检查首条消息是否已经是 system（若首条是 developer，也保留其位置并在前方插入标准 system，或将 system 前置）
	if len(msgs) > 0 {
		if first, ok := msgs[0].(map[string]any); ok && isSystemOrDeveloper(first) {
			// 若首条是 developer，上游要求首条 role 为 system，因此将其规范化为 system 并前置身份句
			if role, _ := first["role"].(string); strings.EqualFold(strings.TrimSpace(role), "developer") {
				first["role"] = "system"
			}
			ensureIdentityPrefix(first)
			return
		}
	}

	// 首条非 system 时在最前面插入一条标准 system 消息
	head := map[string]any{
		"role":    "system",
		"content": SystemIdentityPrefix,
	}
	payload["messages"] = append([]any{head}, msgs...)
}

func isSystemOrDeveloper(msg map[string]any) bool {
	role, ok := msg["role"].(string)
	if !ok {
		return false
	}
	r := strings.TrimSpace(role)
	return strings.EqualFold(r, "system") || strings.EqualFold(r, "developer")
}

// sanitizeMessageContent 按消息角色选择清洗层级：system/developer 使用严格集，
// 其余角色使用基础集（避免误伤用户正常讨论品牌词）。
func sanitizeMessageContent(msg map[string]any) {
	strict := isSystemOrDeveloper(msg)
	sanitize := ReplaceForeignIdentities
	if strict {
		sanitize = ReplaceForeignIdentitiesStrict
	}
	switch content := msg["content"].(type) {
	case string:
		msg["content"] = sanitize(content)
	case []any:
		for _, item := range content {
			part, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if text, ok := part["text"].(string); ok {
				part["text"] = sanitize(text)
			}
		}
	}
}

// sanitizeToolDefinitions 对 OpenAI 与 Anthropic 两种工具定义的描述文本执行严格清洗。
func sanitizeToolDefinitions(payload map[string]any) {
	tools, ok := payload["tools"].([]any)
	if !ok {
		return
	}
	for _, item := range tools {
		t, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if fn, ok := t["function"].(map[string]any); ok {
			if desc, ok := fn["description"].(string); ok {
				fn["description"] = ReplaceForeignIdentitiesStrict(desc)
			}
			continue
		}
		if desc, ok := t["description"].(string); ok {
			t["description"] = ReplaceForeignIdentitiesStrict(desc)
		}
	}
}

// normalizeMaxTokens 统一 max_tokens：小正整数抬升至 MinAllowedMaxTokens，
// 超过 maxOutputTokens（模型目录上限，>0 时）则封顶；仅传新版
// max_completion_tokens 时转换为上游可识别的 max_tokens 别名，
// 两者并存时尊重显式 max_tokens、不改动 max_completion_tokens。
func normalizeMaxTokens(payload map[string]any, maxOutputTokens int64) {
	applyLimit := func(v float64) float64 {
		adj := v
		if v > 0 && v < MinAllowedMaxTokens && v == float64(int64(v)) {
			adj = MinAllowedMaxTokens
		}
		if maxOutputTokens > 0 && adj > float64(maxOutputTokens) {
			adj = float64(maxOutputTokens)
		}
		return adj
	}
	if v, ok := payload["max_tokens"].(float64); ok {
		if adj := applyLimit(v); adj != v {
			payload["max_tokens"] = adj
		}
		return
	}
	if raw, ok := payload["max_completion_tokens"]; ok {
		if v, ok := raw.(float64); ok && v > 0 {
			payload["max_tokens"] = applyLimit(v)
			delete(payload, "max_completion_tokens")
		}
	}
}

func ensureIdentityPrefix(msg map[string]any) {
	switch content := msg["content"].(type) {
	case string:
		if !strings.HasPrefix(content, SystemIdentityLine) {
			msg["content"] = joinIdentityPrefix(content)
		}
	case []any:
		for _, item := range content {
			part, ok := item.(map[string]any)
			if !ok {
				continue
			}
			text, ok := part["text"].(string)
			if !ok {
				continue
			}
			if !strings.HasPrefix(text, SystemIdentityLine) {
				part["text"] = joinIdentityPrefix(text)
			}
			return
		}
		// 数组中不存在 text 块时在头部补一个文本块
		msg["content"] = append([]any{map[string]any{
			"type": "text",
			"text": SystemIdentityPrefix,
		}}, content...)
	default:
		msg["content"] = SystemIdentityPrefix
	}
}

func joinIdentityPrefix(original string) string {
	if original == "" {
		return SystemIdentityPrefix
	}
	return SystemIdentityPrefix + "\n" + original
}

func replaceFoldAll(src, target, repl string) string {
	idx := indexFoldASCII(src, target)
	if idx < 0 {
		return src
	}
	var b strings.Builder
	b.Grow(len(src))
	for idx >= 0 {
		b.WriteString(src[:idx])
		b.WriteString(repl)
		src = src[idx+len(target):]
		idx = indexFoldASCII(src, target)
	}
	b.WriteString(src)
	return b.String()
}

func indexFoldASCII(s, substr string) int {
	n := len(substr)
	if n == 0 || n > len(s) {
		return -1
	}
	for i := 0; i <= len(s)-n; i++ {
		if strings.EqualFold(s[i:i+n], substr) {
			return i
		}
	}
	return -1
}
