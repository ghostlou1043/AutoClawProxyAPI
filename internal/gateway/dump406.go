package gateway

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"autoclaw2api/internal/protocol"
)

const (
	// maxDump406Files 为磁盘保留的 406 最终失败请求样本上限（环形淘汰最旧文件）。
	maxDump406Files = 20
	// maxDump406BodyBytes 为单个请求体字段的落盘上限（2MB），防止超大图像/上下文撑爆磁盘。
	maxDump406BodyBytes = 2 << 20
)

// Dump406Attempt 记录单次实际发往上游的出站请求快照与诊断摘要。
type Dump406Attempt struct {
	Level        string          `json:"level"`
	SizeBytes    int             `json:"size_bytes"`
	Summary      string          `json:"summary"`
	OutboundBody json.RawMessage `json:"outbound_body"`
}

// Dump406Record 描述一份“深度清洗完毕但依旧被上游 406 拒绝”的完整抓包样本，
// 同时保留清洗前原始入站体、常规清洗后出站体与深度清洗后最终出站体，便于做三方 diff 定位 WAF 规则。
type Dump406Record struct {
	ID                    string          `json:"id"`
	CapturedAt            string          `json:"captured_at"`
	Region                string          `json:"region"`
	Account               string          `json:"account"`
	RequestedModel        string          `json:"requested_model"`
	UpstreamModel         string          `json:"upstream_model"`
	Channel               string          `json:"channel"`
	Stream                bool            `json:"stream"`
	HTTPStatus            int             `json:"http_status"`
	UpstreamError         string          `json:"upstream_error"`
	StrippedInboundFields []string        `json:"stripped_inbound_fields,omitempty"`
	RawInboundSizeBytes   int             `json:"raw_inbound_size_bytes"`
	RawInboundSummary     string          `json:"raw_inbound_summary"`
	RawInboundBody        json.RawMessage `json:"raw_inbound_body"`
	FirstAttempt          *Dump406Attempt `json:"first_attempt,omitempty"`
	FinalAttempt          Dump406Attempt  `json:"final_attempt"`
}

// Dump406Summary 为管理列表接口返回的轻量元信息（不含完整 body）。
type Dump406Summary struct {
	ID                    string   `json:"id"`
	CapturedAt            string   `json:"captured_at"`
	Region                string   `json:"region"`
	Account               string   `json:"account"`
	RequestedModel        string   `json:"requested_model"`
	UpstreamModel         string   `json:"upstream_model"`
	Channel               string   `json:"channel"`
	Stream                bool     `json:"stream"`
	HTTPStatus            int      `json:"http_status"`
	UpstreamError         string   `json:"upstream_error"`
	StrippedInboundFields []string `json:"stripped_inbound_fields,omitempty"`
	RawInboundSizeBytes   int      `json:"raw_inbound_size_bytes"`
	RawInboundSummary     string   `json:"raw_inbound_summary"`
	FirstAttemptSummary   string   `json:"first_attempt_summary,omitempty"`
	FinalAttemptSizeBytes int      `json:"final_attempt_size_bytes"`
	FinalAttemptSummary   string   `json:"final_attempt_summary"`
	FileSizeBytes         int64    `json:"file_size_bytes"`
}

// dump406Store 管理 data/dump406 目录下的 406 样本持久化与环形淘汰。
type dump406Store struct {
	mu       sync.Mutex
	maxFiles int
}

func newDump406Store(maxFiles int) *dump406Store {
	if maxFiles <= 0 {
		maxFiles = maxDump406Files
	}
	return &dump406Store{maxFiles: maxFiles}
}

func (s *Server) dump406Dir() string {
	dataDir := strings.TrimSpace(s.cfgMgr.Get().DataDir)
	if dataDir == "" {
		dataDir = "data"
	}
	return filepath.Join(dataDir, "dump406")
}

func sanitizeRawJSONForDump(raw []byte) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage("null")
	}
	if len(raw) > maxDump406BodyBytes {
		trunc, _ := json.Marshal(map[string]any{
			"_truncated":   true,
			"_total_bytes": len(raw),
			"_preview":     string(raw[:4096]),
		})
		return json.RawMessage(trunc)
	}
	if json.Valid(raw) {
		copied := make([]byte, len(raw))
		copy(copied, raw)
		return json.RawMessage(copied)
	}
	quoted, _ := json.Marshal(string(raw))
	return json.RawMessage(quoted)
}

func isValidDump406ID(id string) bool {
	if len(id) < 8 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func (st *dump406Store) Save(dir string, rec Dump406Record) (Dump406Record, string, error) {
	st.mu.Lock()
	defer st.mu.Unlock()

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return rec, "", err
	}
	now := time.Now()
	if rec.CapturedAt == "" {
		rec.CapturedAt = now.Format(time.RFC3339)
	}
	if rec.ID == "" {
		rec.ID = fmt.Sprintf("406_%s_%s", now.Format("20060102_150405"), protocol.RandomHex(6))
	}

	encoded, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return rec, "", err
	}
	filePath := filepath.Join(dir, rec.ID+".json")
	tmpPath := filePath + ".tmp"
	if err := os.WriteFile(tmpPath, encoded, 0o600); err != nil {
		return rec, "", err
	}
	if err := os.Rename(tmpPath, filePath); err != nil {
		_ = os.Remove(tmpPath)
		return rec, "", err
	}

	st.pruneLocked(dir)
	return rec, filePath, nil
}

func (st *dump406Store) pruneLocked(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		files = append(files, e.Name())
	}
	if len(files) <= st.maxFiles {
		return
	}
	sort.Strings(files)
	excess := len(files) - st.maxFiles
	for i := 0; i < excess; i++ {
		_ = os.Remove(filepath.Join(dir, files[i]))
	}
}

func (st *dump406Store) List(dir string) ([]Dump406Summary, error) {
	st.mu.Lock()
	defer st.mu.Unlock()

	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []Dump406Summary{}, nil
		}
		return nil, err
	}
	type fileItem struct {
		name string
		size int64
	}
	var files []fileItem
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		info, errInfo := e.Info()
		if errInfo != nil {
			continue
		}
		files = append(files, fileItem{name: e.Name(), size: info.Size()})
	}
	// 文件名带时间戳前缀，倒序即最新优先
	sort.Slice(files, func(i, j int) bool { return files[i].name > files[j].name })

	out := make([]Dump406Summary, 0, len(files))
	for _, f := range files {
		raw, errRead := os.ReadFile(filepath.Join(dir, f.name))
		if errRead != nil {
			continue
		}
		var rec Dump406Record
		if errUnmarshal := json.Unmarshal(raw, &rec); errUnmarshal != nil {
			continue
		}
		sum := Dump406Summary{
			ID:                    rec.ID,
			CapturedAt:            rec.CapturedAt,
			Region:                rec.Region,
			Account:               rec.Account,
			RequestedModel:        rec.RequestedModel,
			UpstreamModel:         rec.UpstreamModel,
			Channel:               rec.Channel,
			Stream:                rec.Stream,
			HTTPStatus:            rec.HTTPStatus,
			UpstreamError:         rec.UpstreamError,
			StrippedInboundFields: rec.StrippedInboundFields,
			RawInboundSizeBytes:   rec.RawInboundSizeBytes,
			RawInboundSummary:     rec.RawInboundSummary,
			FinalAttemptSizeBytes: rec.FinalAttempt.SizeBytes,
			FinalAttemptSummary:   rec.FinalAttempt.Summary,
			FileSizeBytes:         f.size,
		}
		if rec.FirstAttempt != nil {
			sum.FirstAttemptSummary = rec.FirstAttempt.Summary
		}
		out = append(out, sum)
	}
	return out, nil
}

func (st *dump406Store) ReadRaw(dir, id string) ([]byte, error) {
	if !isValidDump406ID(id) {
		return nil, os.ErrNotExist
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return os.ReadFile(filepath.Join(dir, id+".json"))
}

func (st *dump406Store) DeleteOne(dir, id string) error {
	if !isValidDump406ID(id) {
		return os.ErrNotExist
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return os.Remove(filepath.Join(dir, id+".json"))
}

func (st *dump406Store) Clear(dir string) (int, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	removed := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err == nil {
			removed++
		}
	}
	return removed, nil
}

// captureFinal406 将“深度清洗完毕但依旧返回 406”的完整三阶段请求包落盘，便于下载排查。
func (s *Server) captureFinal406(
	accLabel, region, requestedModel, upstreamModel, channel string,
	stream bool,
	uerr *protocol.UpstreamError,
	rawInbound []byte,
	firstOutbound []byte,
	finalOutbound []byte,
) {
	if s.dump406 == nil {
		return
	}
	rec := Dump406Record{
		Region:                region,
		Account:               accLabel,
		RequestedModel:        requestedModel,
		UpstreamModel:         upstreamModel,
		Channel:               channel,
		Stream:                stream,
		HTTPStatus:            uerr.HTTPStatus,
		UpstreamError:         uerr.Message,
		StrippedInboundFields: protocol.StrippedInboundFields(rawInbound),
		RawInboundSizeBytes:   len(rawInbound),
		RawInboundSummary:     protocol.DiagnoseOutboundBody(rawInbound),
		RawInboundBody:        sanitizeRawJSONForDump(rawInbound),
		FinalAttempt: Dump406Attempt{
			Level:        "aggressive",
			SizeBytes:    len(finalOutbound),
			Summary:      protocol.DiagnoseOutboundBody(finalOutbound),
			OutboundBody: sanitizeRawJSONForDump(finalOutbound),
		},
	}
	if len(firstOutbound) > 0 {
		rec.FirstAttempt = &Dump406Attempt{
			Level:        "standard",
			SizeBytes:    len(firstOutbound),
			Summary:      protocol.DiagnoseOutboundBody(firstOutbound),
			OutboundBody: sanitizeRawJSONForDump(firstOutbound),
		}
	}
	saved, filePath, err := s.dump406.Save(s.dump406Dir(), rec)
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("Gateway", "保存 406 失败请求样本失败: %v", err)
		}
		return
	}
	if s.logger != nil {
		s.logger.Warn("Gateway", "已留存 406 最终失败样本 id=%s（路径=%s，下载接口=/api/admin/dump406/%s）",
			saved.ID, filePath, saved.ID)
	}
}

func (s *Server) handleAdminListDump406(w http.ResponseWriter, _ *http.Request) {
	items, err := s.dump406.List(s.dump406Dir())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "读取 406 样本列表失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":     items,
		"max_files": s.dump406.maxFiles,
		"dir":       s.dump406Dir(),
	})
}

func (s *Server) handleAdminGetDump406(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	raw, err := s.dump406.ReadRaw(s.dump406Dir(), id)
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "未找到指定的 406 样本"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "读取 406 样本失败: " + err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", id+".json"))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) handleAdminDeleteDump406One(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.dump406.DeleteOne(s.dump406Dir(), id); err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "未找到指定的 406 样本"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "删除 406 样本失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "已删除 406 样本 " + id})
}

func (s *Server) handleAdminClearDump406(w http.ResponseWriter, _ *http.Request) {
	removed, err := s.dump406.Clear(s.dump406Dir())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "清空 406 样本失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"message": fmt.Sprintf("已清空 %d 条 406 抓包样本", removed),
		"removed": removed,
	})
}
