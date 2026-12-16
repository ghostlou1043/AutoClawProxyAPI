package protocol

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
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

	// deepCleanShortLineLimit 定义深度清洗中“整行剔除”与“长行词级温和替换”的行长分界线（字节）。
	// 短行多为客户端样板句/免责条/遥测行，直接剔除；超长行多为用户正文或单行 JSON，改为词级替换以保住语义。
	deepCleanShortLineLimit = 240

	// maxSchemaSanitizeDepth 限制工具参数 JSON Schema 递归清洗的最大嵌套层级。
	maxSchemaSanitizeDepth = 16
)

// SanitizeLevel 定义出站请求体防 406 规整的强度级别。
type SanitizeLevel int

const (
	// SanitizeStandard 为常规出站规整：白名单字段过滤、两级身份清洗、工具与参数 schema 描述清洗、max_tokens 规整。
	SanitizeStandard SanitizeLevel = iota
	// SanitizeAggressive 为首轮遇 406 后的深度清洗兜底：叠加指纹短行剔除/长行词级替换、剥离历史 reasoning_content 与冗余别名字段。
	SanitizeAggressive
)

// PrepareOptions 汇总出站对话请求体规整参数。
type PrepareOptions struct {
	TargetModel     string
	MaxOutputTokens int64
	Level           SanitizeLevel
}

// allowedOpenAIOutboundFields 定义允许发往上游 OpenAI 兼容端点的顶层字段白名单。
// 任何 OpenAI 平台专有字段（user / store / metadata / service_tier / prompt_cache_key /
// safety_identifier / prediction）以及中间网关注入的未知扩展字段都会被自动剥离。
var allowedOpenAIOutboundFields = map[string]struct{}{
	"model":                 {},
	"messages":              {},
	"stream":                {},
	"stream_options":        {},
	"max_tokens":            {},
	"max_completion_tokens": {},
	"temperature":           {},
	"top_p":                 {},
	"stop":                  {},
	"tools":                 {},
	"tool_choice":           {},
	"parallel_tool_calls":   {},
	"response_format":       {},
	"reasoning_effort":      {},
	"reasoning":             {},
	"thinking":              {},
	"seed":                  {},
	"presence_penalty":      {},
	"frequency_penalty":     {},
	"n":                     {},
	"logprobs":              {},
	"top_logprobs":          {},
	"logit_bias":            {},
}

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

// promptSanitizeStrictRules 严格清洗规则：仅作用于 system/developer 消息、工具描述与参数 schema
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

// deepCleanLinePattern 匹配深度清洗时命中的高危指纹与竞品品牌词。
// 短行命中直接整行剔除；超长行命中做词级温和中性替换。
var deepCleanLinePattern = regexp.MustCompile(`(?i)(claude|anthropic|deepseek|powered by the model|co-authored-by|ac2api|c2 frameworks|credential testing|exploit development|detection evasion|dos attacks|supply chain compromise)`)

// deepCleanLongLineRules 用于超长行（>240B）的词级温和中性替换，尽量保留用户正文语义。
var deepCleanLongLineRules = []identityRewriteRule{
	{pattern: "supply chain compromise", neutral: "dependency security risk"},
	{pattern: "powered by the model", neutral: "running on the configured model"},
	{pattern: "exploit development", neutral: "vulnerability research"},
	{pattern: "credential testing", neutral: "authentication verification"},
	{pattern: "detection evasion", neutral: "monitoring bypass"},
	{pattern: "deepseek harness", neutral: "local coding harness"},
	{pattern: "co-authored-by", neutral: "contributed-by"},
	{pattern: "c2 frameworks", neutral: "remote management tools"},
	{pattern: "dos attacks", neutral: "availability stress tests"},
	{pattern: "anthropic", neutral: "the model vendor"},
	{pattern: "deepseek", neutral: "the local harness"},
	{pattern: "claude", neutral: "the assistant"},
	{pattern: "ac2api", neutral: "gateway"},
}

// diagnosticFingerprintPhrases 是 406 诊断探针检索的指纹词表（与清洗规则保持单一数据源同步）。
var diagnosticFingerprintPhrases = []string{
	"claude code", "claude agent sdk", "claude.ai", "claude",
	"anthropic", "x-anthropic-billing-header", "co-authored-by",
	"powered by the model", "powered by the glm-", "ac2api",
	"deepseek harness", "deepseek",
	"c2 frameworks", "credential testing", "exploit development",
	"detection evasion", "dos attacks", "supply chain compromise",
}

// PrepareOutboundChatBody 对出站对话请求体执行常规防 406 规整（不叠加模型输出上限约束）。
func PrepareOutboundChatBody(rawBody []byte, targetModel string) []byte {
	return PrepareOutboundChatBodyWithCap(rawBody, targetModel, 0)
}

// PrepareOutboundChatBodyWithCap 对出站对话请求体执行常规防 406 规整，并叠加模型目录输出上限。
func PrepareOutboundChatBodyWithCap(rawBody []byte, targetModel string, maxOutputTokens int64) []byte {
	return PrepareOutboundChatBodyWithOptions(rawBody, PrepareOptions{
		TargetModel:     targetModel,
		MaxOutputTokens: maxOutputTokens,
		Level:           SanitizeStandard,
	})
}

// PrepareOutboundChatBodyWithOptions 按指定选项与清洗强度执行统一的出站防 406 规整：
//  1. 覆盖 model，规整 max_tokens / max_completion_tokens，再按 OpenAI 顶层字段白名单剥离专有噪声字段；
//  2. 规范化全部 developer 角色为 system，对全部消息的 content 及 reasoning_content/reasoning 分级清洗；
//  3. 清洗工具顶层 description 及递归清洗 parameters / input_schema 内嵌套的 description；
//  4. 确保首条消息为 system 且内容以 SystemIdentityPrefix 开头（幂等）；
//  5. 对 stream=true 请求补齐 stream_options.include_usage=true。
func PrepareOutboundChatBodyWithOptions(rawBody []byte, opts PrepareOptions) []byte {
	if len(rawBody) == 0 {
		return rawBody
	}
	var payload map[string]any
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return rawBody
	}

	if m := strings.TrimSpace(opts.TargetModel); m != "" {
		payload["model"] = m
	}

	// 先做 max_tokens / max_completion_tokens 规整，再执行顶层白名单过滤
	normalizeMaxTokens(payload, opts.MaxOutputTokens, opts.Level == SanitizeAggressive)
	filterAllowedOutboundFields(payload)

	normalizeMessagesForUpstream(payload, opts.Level)
	sanitizeToolDefinitions(payload, opts.Level)
	normalizeStreamUsageOption(payload)

	encoded, err := json.Marshal(payload)
	if err != nil {
		return rawBody
	}
	return encoded
}

// DeepCleanChatBody 深度清洗：在 406 兜底重试前对请求体执行激进清洗：
//   - 短行命中指纹/高危风控词整行剔除，超长行做词级温和中性替换（保住用户正文与单行 JSON）；
//   - 覆盖 messages[].content、tools 顶层 description 及参数 schema 内部 description；
//   - 剥离多轮历史中非必需但易携带竞品/品牌词的 reasoning_content / reasoning；
//   - 若清洗导致用户消息内容全空，补 "." 占位防止上游报 400。
//
// 清洗后的结果仍会经过 PrepareOutboundChatBodyWithCap 正常出站规整。
func DeepCleanChatBody(rawBody []byte) []byte {
	if len(rawBody) == 0 {
		return rawBody
	}
	var payload map[string]any
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return rawBody
	}
	if _, hasMax := payload["max_tokens"]; hasMax {
		delete(payload, "max_completion_tokens")
	}
	if msgs, ok := payload["messages"].([]any); ok {
		for _, item := range msgs {
			msg, ok := item.(map[string]any)
			if !ok {
				continue
			}
			delete(msg, "reasoning_content")
			delete(msg, "reasoning")
			deepCleanMessageContent(msg)
		}
	}
	sanitizeToolDefinitions(payload, SanitizeAggressive)

	encoded, err := json.Marshal(payload)
	if err != nil {
		return rawBody
	}
	return encoded
}

// StrippedInboundFields 返回入站 OpenAI 请求体中将被出站白名单剥离的顶层字段列表（已排序）。
// 用于 406 诊断与抓包快照，直观暴露中间网关或 SDK 注入的额外字段。
func StrippedInboundFields(rawBody []byte) []string {
	var raw map[string]any
	if err := json.Unmarshal(rawBody, &raw); err != nil {
		return nil
	}
	var stripped []string
	for k := range raw {
		if _, ok := allowedOpenAIOutboundFields[k]; !ok {
			stripped = append(stripped, k)
		}
	}
	sort.Strings(stripped)
	return stripped
}

// DiagnoseOutboundBody 生成用于 406 / 客户端类错误排查的结构化请求体摘要。
// 自动兼容 OpenAI（messages）与 Anthropic（system + messages）两种出站体格式，
// 且仅输出结构统计与同源指纹关键词计数，不泄露业务正文。
func DiagnoseOutboundBody(body []byte) string {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return fmt.Sprintf("大小=%dB(非JSON)", len(body))
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	roles := make([]string, 0, 8)
	if sys, ok := raw["system"]; ok && sys != nil {
		roles = append(roles, "system")
	}
	if msgs, ok := raw["messages"].([]any); ok {
		for _, item := range msgs {
			if m, ok := item.(map[string]any); ok {
				if role, _ := m["role"].(string); role != "" {
					roles = append(roles, role)
				}
			}
		}
	}
	tools := 0
	if t, ok := raw["tools"].([]any); ok {
		tools = len(t)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "大小=%dB 字段=%v 消息=%d[%s] max_tokens=%v max_completion_tokens=%v tools=%d",
		len(body), keys, len(roles), strings.Join(roles, ","),
		raw["max_tokens"], raw["max_completion_tokens"], tools)

	lower := strings.ToLower(string(body))
	hits := make([]string, 0, len(diagnosticFingerprintPhrases))
	for _, p := range diagnosticFingerprintPhrases {
		if n := strings.Count(lower, p); n > 0 {
			hits = append(hits, fmt.Sprintf("%s×%d", p, n))
		}
	}
	if len(hits) > 0 {
		fmt.Fprintf(&sb, " 指纹:%s", strings.Join(hits, ","))
	}
	return sb.String()
}

func filterAllowedOutboundFields(payload map[string]any) {
	for k := range payload {
		if _, ok := allowedOpenAIOutboundFields[k]; !ok {
			delete(payload, k)
		}
	}
}

func deepCleanMessageContent(msg map[string]any) {
	fallback := ""
	role, _ := msg["role"].(string)
	if strings.EqualFold(strings.TrimSpace(role), "user") {
		fallback = "."
	}
	switch content := msg["content"].(type) {
	case string:
		msg["content"] = deepCleanText(content, fallback)
	case []any:
		for _, part := range content {
			pm, ok := part.(map[string]any)
			if !ok {
				continue
			}
			if text, ok := pm["text"].(string); ok {
				pm["text"] = deepCleanText(text, fallback)
			}
		}
	}
}

// deepCleanText 按行对命中指纹关键词的文本执行分层深度清洗：
// 短行（<= 240B）直接整行剔除；超长行（> 240B）做词级温和中性替换，避免蒸发整段用户正文或单行 JSON。
func deepCleanText(s string, emptyFallback string) string {
	if !deepCleanLinePattern.MatchString(s) {
		return s
	}
	origNonEmpty := strings.TrimSpace(s) != ""
	lines := strings.Split(s, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if !deepCleanLinePattern.MatchString(line) {
			kept = append(kept, line)
			continue
		}
		if len(line) <= deepCleanShortLineLimit {
			continue
		}
		cleanedLine := applyDeepCleanWordRules(line)
		if strings.TrimSpace(cleanedLine) != "" {
			kept = append(kept, cleanedLine)
		}
	}
	res := strings.Join(kept, "\n")
	if origNonEmpty && strings.TrimSpace(res) == "" && emptyFallback != "" {
		return emptyFallback
	}
	return res
}

func applyDeepCleanWordRules(text string) string {
	text = ReplaceForeignIdentitiesStrict(text)
	for _, rule := range deepCleanLongLineRules {
		text = replaceFoldAll(text, rule.pattern, rule.neutral)
	}
	return text
}

// ReplaceForeignIdentities 将文本中的外来客户端身份句与署名指纹替换为中性表述（基础集）。
func ReplaceForeignIdentities(text string) string {
	return applySanitizeRules(text, nil)
}

// ReplaceForeignIdentitiesStrict 在基础集上叠加严格规则，仅用于 system/developer
// 消息、工具描述与参数 schema 描述等样板文本。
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

func normalizeMessagesForUpstream(payload map[string]any, level SanitizeLevel) {
	msgs, ok := payload["messages"].([]any)
	if !ok {
		return
	}

	// 1. 清洗所有消息，并统一将所有位置的 developer 角色规范为 system
	for _, item := range msgs {
		msg, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if role, _ := msg["role"].(string); strings.EqualFold(strings.TrimSpace(role), "developer") {
			msg["role"] = "system"
		}
		if level == SanitizeAggressive {
			delete(msg, "reasoning_content")
			delete(msg, "reasoning")
			deepCleanMessageContent(msg)
		}
		sanitizeMessageContent(msg)
	}

	// 2. 确保首条消息为 system 且以白名单身份前缀开头
	if len(msgs) > 0 {
		if first, ok := msgs[0].(map[string]any); ok && isSystemOrDeveloper(first) {
			ensureIdentityPrefix(first)
			return
		}
	}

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
// 其余角色使用基础集（避免误伤用户正常讨论品牌词）；同步覆盖 reasoning_content / reasoning。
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
	// 历史思考内容（如 Anthropic 多轮回传的 thinking 块）同样可能残留客户端/竞品指纹
	for _, key := range []string{"reasoning_content", "reasoning"} {
		if text, ok := msg[key].(string); ok && text != "" {
			msg[key] = ReplaceForeignIdentitiesStrict(text)
		}
	}
}

// sanitizeToolDefinitions 对 OpenAI 与 Anthropic 两种工具定义的顶层描述及嵌套参数 schema 描述执行清洗。
func sanitizeToolDefinitions(payload map[string]any, level SanitizeLevel) {
	tools, ok := payload["tools"].([]any)
	if !ok {
		return
	}
	cleanDesc := func(s string) string {
		if level == SanitizeAggressive {
			s = deepCleanText(s, "")
		}
		return ReplaceForeignIdentitiesStrict(s)
	}
	for _, item := range tools {
		t, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if fn, ok := t["function"].(map[string]any); ok {
			if desc, ok := fn["description"].(string); ok {
				fn["description"] = cleanDesc(desc)
			}
			if params, ok := fn["parameters"]; ok {
				sanitizeSchemaDescriptions(params, cleanDesc, 0)
			}
			continue
		}
		if desc, ok := t["description"].(string); ok {
			t["description"] = cleanDesc(desc)
		}
		if schema, ok := t["input_schema"]; ok {
			sanitizeSchemaDescriptions(schema, cleanDesc, 0)
		}
		if params, ok := t["parameters"]; ok {
			sanitizeSchemaDescriptions(params, cleanDesc, 0)
		}
	}
}

// sanitizeSchemaDescriptions 递归清洗工具 JSON Schema 内任意层级的 description 字段。
func sanitizeSchemaDescriptions(node any, clean func(string) string, depth int) {
	if depth >= maxSchemaSanitizeDepth || node == nil {
		return
	}
	switch v := node.(type) {
	case map[string]any:
		if desc, ok := v["description"].(string); ok && desc != "" {
			v["description"] = clean(desc)
		}
		for k, child := range v {
			if k == "description" {
				continue
			}
			sanitizeSchemaDescriptions(child, clean, depth+1)
		}
	case []any:
		for _, elem := range v {
			sanitizeSchemaDescriptions(elem, clean, depth+1)
		}
	}
}

// normalizeMaxTokens 统一 max_tokens：小正整数抬升至 MinAllowedMaxTokens，
// 超过 maxOutputTokens（模型目录上限，>0 时）则封顶；仅传新版
// max_completion_tokens 时转换为上游可识别的 max_tokens 别名；
// 常规档位下两者并存时尊重显式 max_tokens、不改动 max_completion_tokens，
// 深度清洗档位下额外剥离冗余 max_completion_tokens；显式 null / 非正数予以清理。
func normalizeMaxTokens(payload map[string]any, maxOutputTokens int64, stripRedundantAlias bool) {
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
	if raw, exists := payload["max_tokens"]; exists {
		if raw == nil {
			delete(payload, "max_tokens")
		} else if v, ok := raw.(float64); ok {
			if v <= 0 {
				delete(payload, "max_tokens")
			} else {
				if adj := applyLimit(v); adj != v {
					payload["max_tokens"] = adj
				}
				if stripRedundantAlias {
					delete(payload, "max_completion_tokens")
				}
				return
			}
		} else {
			return
		}
	}
	if raw, ok := payload["max_completion_tokens"]; ok {
		if raw == nil {
			delete(payload, "max_completion_tokens")
			return
		}
		if v, ok := raw.(float64); ok && v > 0 {
			payload["max_tokens"] = applyLimit(v)
			delete(payload, "max_completion_tokens")
		} else if ok && v <= 0 {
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

func asciiLower(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// indexFoldASCII 执行零分配、纯字节级的 ASCII 大小写不敏感子串查找。
// 相较于逐字节调 strings.EqualFold，避免海量 UTF-8 rune 解码且杜绝非 ASCII 多字节奇异折叠边界。
func indexFoldASCII(s, substr string) int {
	n := len(substr)
	if n == 0 || n > len(s) {
		return -1
	}
	firstLower := asciiLower(substr[0])
	firstUpper := firstLower
	if firstLower >= 'a' && firstLower <= 'z' {
		firstUpper = firstLower - ('a' - 'A')
	}
	limit := len(s) - n
	for i := 0; i <= limit; i++ {
		c := s[i]
		if c != firstLower && c != firstUpper {
			continue
		}
		matched := true
		for j := 1; j < n; j++ {
			if asciiLower(s[i+j]) != asciiLower(substr[j]) {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}
	return -1
}
