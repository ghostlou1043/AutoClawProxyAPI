package gateway

import (
	"encoding/json"
	"fmt"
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
// 大小、消息角色序列、max_tokens/max_completion_tokens、工具数量与命中的指纹关键词计数。
// 摘要只包含结构与关键词计数，不泄露消息正文。
func summarizeChatBody(body []byte) string {
	var payload struct {
		Messages []struct {
			Role string `json:"role"`
		} `json:"messages"`
		MaxTokens           any   `json:"max_tokens"`
		MaxCompletionTokens any   `json:"max_completion_tokens"`
		Tools               []any `json:"tools"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return fmt.Sprintf("大小=%dB(非JSON)", len(body))
	}
	roles := make([]string, 0, len(payload.Messages))
	for _, m := range payload.Messages {
		roles = append(roles, m.Role)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "大小=%dB 消息=%d[%s] max_tokens=%v max_completion_tokens=%v tools=%d",
		len(body), len(payload.Messages), strings.Join(roles, ","),
		payload.MaxTokens, payload.MaxCompletionTokens, len(payload.Tools))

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
