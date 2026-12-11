package translator

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"autoclaw2api/internal/protocol"
)

// TestDump406Samples 诊断用（临时）：将疑似触发上游 406 的请求样本走完整出站管线
// （Anthropic 样本先转 OpenAI，再统一过 PrepareOutboundChatBody），
// 输出每个样本出站体的顶层字段与敏感词残留，并汇总多份样本的共同残留。
// 样本文件缺失时自动跳过对应样本。
func TestDump406Samples(t *testing.T) {
	files := []string{
		"../../tmp/406_sample.json",
		"../../tmp/406_sample2.json",
		"../../tmp/406_sample3.json",
	}
	type residue map[string]int
	totals := map[string]residue{}

	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Logf("样本缺失，跳过 %s: %v", f, err)
			continue
		}
		label := strings.TrimPrefix(strings.TrimPrefix(f, "../../tmp/"), "406_")

		var oai []byte
		var req map[string]any
		if err := json.Unmarshal(raw, &req); err != nil {
			t.Fatalf("%s 解析失败: %v", label, err)
		}
		if _, isAnthropic := req["system"]; isAnthropic {
			var err error
			oai, _, _, err = AnthropicToOpenAIRequest(raw)
			if err != nil {
				t.Fatalf("%s Anthropic 转换失败: %v", label, err)
			}
			t.Logf("【%s】入口: /v1/messages (Anthropic 格式)", label)
		} else {
			oai = raw
			t.Logf("【%s】入口: /v1/chat/completions (OpenAI 格式)", label)
		}

		outbound := protocol.PrepareOutboundChatBody(oai, "zai_glm-5.3-flash")
		var out map[string]any
		if err := json.Unmarshal(outbound, &out); err != nil {
			t.Fatalf("%s 出站体解析失败: %v", label, err)
		}

		keys := make([]string, 0, len(out))
		for k := range out {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		t.Logf("【%s】出站顶层字段: %v (大小=%d B)", label, keys, len(outbound))
		if mt, ok := out["max_tokens"].(float64); ok {
			t.Logf("【%s】max_tokens=%v", label, mt)
		}
		if tools, ok := out["tools"].([]any); ok {
			t.Logf("【%s】tools数量=%d", label, len(tools))
		}

		msgs, _ := out["messages"].([]any)
		res := residue{}
		for i, item := range msgs {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			role, _ := m["role"].(string)
			content := stringifyContent(m["content"])
			lower := strings.ToLower(content)
			for _, s := range suspectPhrases {
				if n := strings.Count(lower, s); n > 0 {
					res[s] += n
					t.Logf("【%s】消息[%d] role=%s 残留 %q ×%d 例: …%s…",
						label, i, role, s, n, sampleContext(content, s))
				}
			}
		}
		totals[label] = res
	}

	if len(totals) < 2 {
		t.Skipf("样本不足两份，无法取交集（当前 %d 份）", len(totals))
		return
	}

	// 交集：两份样本出站体中都残留的敏感词 → 406 共同触发候选
	common := residue{}
	first := true
	for _, r := range totals {
		if first {
			for k, v := range r {
				common[k] = v
			}
			first = false
			continue
		}
		for k := range common {
			if _, ok := r[k]; !ok {
				delete(common, k)
			}
		}
	}
	names := make([]string, 0, len(common))
	for k := range common {
		names = append(names, fmt.Sprintf("%s×%d", k, common[k]))
	}
	sort.Strings(names)
	t.Logf("══ 两份样本出站体共同残留（406 共同触发候选）: %v", names)

	// 差集：仅其中一份残留 → 可排除的共同触发嫌疑
	for _, f := range files {
		label := strings.TrimPrefix(strings.TrimPrefix(f, "../../tmp/"), "406_")
		r, ok := totals[label]
		if !ok {
			continue
		}
		var uniq []string
		for k := range r {
			if _, inCommon := common[k]; !inCommon {
				uniq = append(uniq, k)
			}
		}
		sort.Strings(uniq)
		t.Logf("══ 仅【%s】残留（非共同，可排除）: %v", label, uniq)
	}
}

var suspectPhrases = []string{
	"claude code", "claude agent sdk", "anthropic", "claude.ai",
	"x-anthropic-billing-header", "cc_version", "co-authored-by",
	"noreply@anthropic.com", "codex", "deepseek", "cherry studio",
	"ac2api", "powered by the model", "fleetview",
	"claude-fable", "claude-opus", "claude-sonnet", "claude-haiku",
	"credential testing", "exploit development", "c2 frameworks",
	"detection evasion", "dos attacks",
}

func stringifyContent(v any) string {
	switch c := v.(type) {
	case string:
		return c
	case []any:
		var b strings.Builder
		for _, part := range c {
			if m, ok := part.(map[string]any); ok {
				if text, ok := m["text"].(string); ok {
					b.WriteString(text)
					b.WriteString("\n")
				}
			}
		}
		return b.String()
	default:
		return fmt.Sprintf("%v", v)
	}
}

func sampleContext(s, needle string) string {
	lower := strings.ToLower(s)
	idx := strings.Index(lower, needle)
	if idx < 0 {
		return ""
	}
	start := idx - 45
	if start < 0 {
		start = 0
	}
	end := idx + len(needle) + 45
	if end > len(s) {
		end = len(s)
	}
	return strings.ReplaceAll(s[start:end], "\n", " ")
}
