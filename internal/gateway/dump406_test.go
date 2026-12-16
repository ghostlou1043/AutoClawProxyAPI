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
	"autoclaw2api/internal/proxypool"
	"autoclaw2api/internal/scheduler"
)

func TestDump406CaptureAdminAPIAndNoAccountFailurePollution(t *testing.T) {
	var (
		mu         sync.Mutex
		always406  bool
		callCount  int
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		raw := buf.String()

		mu.Lock()
		callCount++
		force := always406
		mu.Unlock()

		if force || strings.Contains(strings.ToLower(raw), "deepseek") {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: {\"id\":\"ok_1\",\"object\":\"chat.completion.chunk\",\"model\":\"zai_glm-5.4\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"healed\"}}]}\n\n"))
		_, _ = w.Write([]byte("data: {\"id\":\"ok_1\",\"object\":\"chat.completion.chunk\",\"model\":\"zai_glm-5.4\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer upstream.Close()

	dir := t.TempDir()
	authDir := filepath.Join(dir, "auths")
	if err := os.MkdirAll(authDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(authDir, "autoclawglobal-d1.json"), []byte(`{"region":"global","accessToken":"tok_dump","userId":"d1"}`), 0o600); err != nil {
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
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	logger := logging.New("warn", 50)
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

	// 1. 首次 406 经深度清洗自愈后：不污染账号 FailedCount / LastError，且不生成 406 失败抓包
	reqHeal := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(`{
		"model": "zai_glm-5.4",
		"stream": true,
		"messages": [{"role":"user","content":"normal\nDeepSeek line"}]
	}`)))
	recHeal := httptest.NewRecorder()
	handler.ServeHTTP(recHeal, reqHeal)
	if recHeal.Code != http.StatusOK || !strings.Contains(recHeal.Body.String(), "healed") {
		t.Fatalf("expected 406 self-heal success, code=%d body=%s", recHeal.Code, recHeal.Body.String())
	}
	views := pool.ListViews()
	if len(views) != 1 || views[0].FailedCount != 0 || views[0].LastError != "" {
		t.Fatalf("self-healed 406 should not pollute account failure stats: %+v", views)
	}
	items, err := srv.dump406.List(srv.dump406Dir())
	if err != nil || len(items) != 0 {
		t.Fatalf("self-healed 406 should not leave dump files, items=%+v err=%v", items, err)
	}

	// 2. 深度清洗后依然 406：完整留存清洗前、常规清洗出站、深度清洗出站三阶段请求包，并可通过管理 API 列表/下载/删除
	mu.Lock()
	always406 = true
	mu.Unlock()
	inboundPayload := `{
		"model": "zai_glm-5.4",
		"stream": true,
		"store": true,
		"metadata": {"client": "axon_gw"},
		"messages": [
			{"role": "system", "content": "You are Claude Code."},
			{"role": "user", "content": "keep me\nDeepSeek trigger line"}
		]
	}`
	reqFail := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(inboundPayload)))
	recFail := httptest.NewRecorder()
	handler.ServeHTTP(recFail, reqFail)
	if recFail.Code != http.StatusNotAcceptable {
		t.Fatalf("expected HTTP 406, got %d body=%s", recFail.Code, recFail.Body.String())
	}

	// 走管理 API（初始化面板密码并登录拿 Cookie）验证列表、下载、防路径穿越和删除
	setupReq := httptest.NewRequest(http.MethodPost, "/api/admin/auth/setup", bytes.NewReader([]byte(`{"password":"secret-password-123"}`)))
	setupRec := httptest.NewRecorder()
	handler.ServeHTTP(setupRec, setupReq)
	if setupRec.Code != http.StatusOK {
		t.Fatalf("panel setup failed: code=%d body=%s", setupRec.Code, setupRec.Body.String())
	}
	cookies := setupRec.Result().Cookies()
	addAuth := func(req *http.Request) {
		for _, c := range cookies {
			req.AddCookie(c)
		}
	}

	listReq := httptest.NewRequest(http.MethodGet, "/api/admin/dump406", nil)
	addAuth(listReq)
	listRec := httptest.NewRecorder()
	handler.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list dump406 failed: code=%d body=%s", listRec.Code, listRec.Body.String())
	}
	var listResp struct {
		Items []Dump406Summary `json:"items"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil || len(listResp.Items) != 1 {
		t.Fatalf("expected 1 dump406 item, got resp=%s err=%v", listRec.Body.String(), err)
	}
	dumpID := listResp.Items[0].ID

	// 下载完整 JSON 校验清洗前（raw_inbound_body）、常规出站（first_attempt）与最终深度出站（final_attempt）
	getReq := httptest.NewRequest(http.MethodGet, "/api/admin/dump406/"+dumpID+"?download=1", nil)
	addAuth(getReq)
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("get dump406 failed: code=%d body=%s", getRec.Code, getRec.Body.String())
	}
	if cd := getRec.Header().Get("Content-Disposition"); !strings.Contains(cd, dumpID+".json") {
		t.Fatalf("expected attachment Content-Disposition, got %q", cd)
	}
	var rec Dump406Record
	if err := json.Unmarshal(getRec.Body.Bytes(), &rec); err != nil {
		t.Fatalf("decode dump406 record failed: %v", err)
	}
	if !strings.Contains(string(rec.RawInboundBody), `"metadata"`) || !strings.Contains(string(rec.RawInboundBody), "DeepSeek trigger line") {
		t.Fatalf("raw_inbound_body should preserve original uncleaned payload: %s", string(rec.RawInboundBody))
	}
	if rec.FirstAttempt == nil || strings.Contains(string(rec.FirstAttempt.OutboundBody), `"metadata"`) || !strings.Contains(string(rec.FirstAttempt.OutboundBody), "DeepSeek trigger line") {
		t.Fatalf("first_attempt should reflect standard-cleaned outbound body: %+v", rec.FirstAttempt)
	}
	if strings.Contains(strings.ToLower(string(rec.FinalAttempt.OutboundBody)), "deepseek") || !strings.Contains(string(rec.FinalAttempt.OutboundBody), "keep me") {
		t.Fatalf("final_attempt should reflect aggressively-cleaned outbound body: %s", string(rec.FinalAttempt.OutboundBody))
	}

	// 路径穿越校验
	badReq := httptest.NewRequest(http.MethodGet, "/api/admin/dump406/.._secret", nil)
	addAuth(badReq)
	badRec := httptest.NewRecorder()
	handler.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusNotFound {
		t.Fatalf("invalid dump ID should return 404, got %d", badRec.Code)
	}

	// 清空全部样本
	delReq := httptest.NewRequest(http.MethodDelete, "/api/admin/dump406", nil)
	addAuth(delReq)
	delRec := httptest.NewRecorder()
	handler.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("clear dump406 failed: code=%d body=%s", delRec.Code, delRec.Body.String())
	}
	after, _ := srv.dump406.List(srv.dump406Dir())
	if len(after) != 0 {
		t.Fatalf("expected 0 items after clear, got %d", len(after))
	}
}

func TestDump406RingBufferPruning(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dump406")
	st := newDump406Store(3)
	for i := 0; i < 5; i++ {
		_, _, err := st.Save(dir, Dump406Record{
			ID:             "406_20260101_00000" + string(rune('1'+i)) + "_abcdef",
			UpstreamModel:  "zai_glm-5.4",
			RawInboundBody: json.RawMessage(`{"a":1}`),
			FinalAttempt:   Dump406Attempt{OutboundBody: json.RawMessage(`{"a":1}`)},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	items, err := st.List(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 {
		t.Fatalf("expected ring buffer cap 3, got %d", len(items))
	}
	if items[0].ID != "406_20260101_000005_abcdef" || items[2].ID != "406_20260101_000003_abcdef" {
		t.Fatalf("expected newest 3 records kept, got: %+v", items)
	}
}

type trackingResponseWriter struct {
	header      http.Header
	body        bytes.Buffer
	writeHeader int
	status      int
}

func (w *trackingResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}
func (w *trackingResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(p)
}
func (w *trackingResponseWriter) WriteHeader(code int) {
	w.writeHeader++
	w.status = code
}
func (w *trackingResponseWriter) Flush() {}

func TestJSONHeartbeatStopAndSingleWriteHeader(t *testing.T) {
	w := &trackingResponseWriter{}
	hb := startJSONHeartbeat(w)
	// 模拟 15s 后已经写出一个保活空格
	_, _ = hb.Write([]byte(" "))
	hb.Stop()

	// 再调用 WriteResponse / WriteJSONObject 不得重复调用 WriteHeader
	hb.WriteResponse(http.StatusOK, []byte(`{"ok":true}`))
	if w.writeHeader != 0 {
		t.Fatalf("expected WriteHeader skipped after heartbeat wrote space, got %d calls", w.writeHeader)
	}
	if !strings.Contains(w.body.String(), `{"ok":true}`) {
		t.Fatalf("unexpected body: %q", w.body.String())
	}

	// 未写出保活空格时，WriteJSONObject 应正常设置一次错误状态码
	w2 := &trackingResponseWriter{}
	hb2 := startJSONHeartbeat(w2)
	hb2.Stop()
	hb2.WriteJSONObject(http.StatusNotAcceptable, map[string]any{"error": map[string]any{"message": "blocked"}})
	if w2.writeHeader != 1 || w2.status != http.StatusNotAcceptable {
		t.Fatalf("expected single WriteHeader(406), got calls=%d status=%d", w2.writeHeader, w2.status)
	}
}
