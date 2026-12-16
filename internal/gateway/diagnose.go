package gateway

import "autoclaw2api/internal/protocol"

// summarizeChatBody 复用 protocol 层的同源诊断探针，保证诊断词表与防 406 清洗规则永不漂移。
func summarizeChatBody(body []byte) string {
	return protocol.DiagnoseOutboundBody(body)
}
