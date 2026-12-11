package gateway

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// fingerprintPhrases 是客户端类错误诊断时在请求体中检索的指纹关键词
// （与 protocol 层清洗规则针对的 406 嫌疑集合保持一致）。
var fingerprintPhrases = []string{
	"claude code", "claude agent sdk", "anthropic", "claude.ai",
	"x-anthropic-billing-header", "co-authored-by", "powered by the model",
	"ac2api", "deepseek harness", "c2 frameworks", "credential testing",
	"exploit development", "detection evasion", "dos attacks",
}

// summarizeChatBody 生成用于客户端类错误（如上游 406）诊断的请求体摘要：
// 大小、顶层字段列表、消息角色序列、max_tokens/max_completion_tokens、
// 工具数量与命中的指纹关键词计数。顶层字段列表用于暴露中间网关
// （如 AxonHub）对请求体补充的字段。摘要只包含结构与关键词计数，不泄露消息正文。
func summarizeChatBody(body []byte) string {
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
	hits := make([]string, 0, len(fingerprintPhrases))
	for _, p := range fingerprintPhrases {
		if n := strings.Count(lower, p); n > 0 {
			hits = append(hits, fmt.Sprintf("%s×%d", p, n))
		}
	}
	if len(hits) > 0 {
		fmt.Fprintf(&sb, " 指纹:%s", strings.Join(hits, ","))
	}
	return sb.String()
}
