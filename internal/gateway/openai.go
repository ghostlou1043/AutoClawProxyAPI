package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"autoclaw2api/internal/accounts"
	"autoclaw2api/internal/protocol"
	"autoclaw2api/internal/translator"
	"autoclaw2api/internal/usage"
)

// handleListModels 实现 OpenAI 兼容的 GET /v1/models。
func (s *Server) handleListModels(w http.ResponseWriter, _ *http.Request) {
	items := s.router.ListOpenAIModels()
	now := time.Now().Unix()
	data := make([]map[string]any, 0, len(items))
	for _, m := range items {
		owner := "autoclaw2api"
		if m.Channel != "" {
			owner = m.Channel
		}
		data = append(data, map[string]any{
			"id":       m.ID,
			"object":   "model",
			"created":  now,
			"owned_by": owner,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   data,
	})
}

// handleChatCompletions 实现 OpenAI 兼容的 POST /v1/chat/completions（流式与非流式）。
func (s *Server) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "读取请求体失败: "+err.Error())
		return
	}

	var meta struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}
	if err := json.Unmarshal(rawBody, &meta); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "请求体不是合法 JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(meta.Model) == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "缺少必需字段 model")
		return
	}

	stickyKey := deriveStickySessionKey(meta.Model, rawBody, rawBody)

	if meta.Stream {
		streamBody := ensureStreamIncludeUsage(rawBody)
		resp, usedAcc, err := s.executeChatStreamWithFailover(r.Context(), meta.Model, streamBody, stickyKey)
		if err != nil {
			writeOpenAIUpstreamError(w, err)
			return
		}
		sniffBody := s.wrapStreamForUsage(resp.Body, meta.Model, usedAcc, usage.ProtocolOpenAIChat)
		defer func() { _ = sniffBody.Close() }()
		s.streamOpenAIPassthrough(w, sniffBody, usedAcc)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	hb := startJSONHeartbeat(w)
	payload, usedAcc, err := s.executeChatWithFailover(r.Context(), meta.Model, rawBody, stickyKey)
	hb.Stop()
	if err != nil {
		writeOpenAIUpstreamErrorWithHB(hb, err)
		return
	}
	s.recordNonStreamUsage(payload, meta.Model, usedAcc, usage.ProtocolOpenAIChat)
	hb.WriteResponse(http.StatusOK, payload)
}

// handleResponses 实现 OpenAI 兼容的 POST /v1/responses（含非流式与流式事件转换）。
func (s *Server) handleResponses(w http.ResponseWriter, r *http.Request) {
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "读取请求体失败: "+err.Error())
		return
	}

	chatBody, model, stream, err := translator.ResponsesToOpenAIRequest(rawBody)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}
	if model == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "缺少必需字段 model")
		return
	}

	stickyKey := deriveStickySessionKey(model, rawBody, chatBody)

	if stream {
		resp, usedAcc, err := s.executeChatStreamWithFailover(r.Context(), model, chatBody, stickyKey)
		if err != nil {
			writeOpenAIUpstreamError(w, err)
			return
		}
		sniffBody := s.wrapStreamForUsage(resp.Body, model, usedAcc, usage.ProtocolOpenAIResponses)
		defer func() { _ = sniffBody.Close() }()

		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)

		flusher, _ := w.(http.Flusher)
		conv := translator.NewResponsesStreamConverter(model)
		scanSSEData(sniffBody, func(data []byte) bool {
			for _, frame := range conv.ProcessSSEData(data) {
				if _, err := w.Write(frame); err != nil {
					return false
				}
			}
			if flusher != nil {
				flusher.Flush()
			}
			return true
		})
		for _, frame := range conv.Finish() {
			_, _ = w.Write(frame)
		}
		if flusher != nil {
			flusher.Flush()
		}
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	hb := startJSONHeartbeat(w)
	payload, usedAcc, err := s.executeChatWithFailover(r.Context(), model, chatBody, stickyKey)
	hb.Stop()
	if err != nil {
		writeOpenAIUpstreamErrorWithHB(hb, err)
		return
	}
	s.recordNonStreamUsage(payload, model, usedAcc, usage.ProtocolOpenAIResponses)
	converted, err := translator.OpenAIToResponsesResponse(payload, model)
	if err != nil {
		hb.WriteJSONObject(http.StatusBadGateway, map[string]any{
			"error": map[string]any{"message": "转换 Responses 响应失败: " + err.Error(), "type": "server_error"},
		})
		return
	}
	hb.WriteResponse(http.StatusOK, converted)
}

func (s *Server) streamOpenAIPassthrough(w http.ResponseWriter, body io.Reader, _ *accounts.Account) {
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	reader := bufio.NewReaderSize(body, 32*1024)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			if _, wErr := w.Write(line); wErr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) buildThinkingPolicy(target accounts.RouteTarget) protocol.ThinkingPolicy {
	tcfg := s.cfgMgr.Get().Thinking
	return protocol.ThinkingPolicy{
		Mode:                      tcfg.Mode,
		HideReasoningWhenDisabled: tcfg.HideReasoningWhenDisabled,
		AllowClientOverride:       tcfg.AllowClientOverride,
		ModelOverride:             target.ThinkingOverride,
	}
}

// executeChatWithFailover 执行带短时会话粘性、指数退避与自动切号故障转移的非流式对话请求。
//
// 主路径为内部流式聚合（见 nonstream.go）：先改发 stream:true，聚合 SSE
// 后返回标准 JSON，规避上游 stream:false 不投递用户消息的缺陷。
// 仅在两种情况下回退到直接非流式请求：流式聚合收到 0 帧，或流式
// 请求报普通客户端类错误（个别模型不支持 stream 参数）。HTTP 406（已在流式侧
// 完成深度清洗兜底的内容风控）以及限流/额度/瞬态错误不回退，避免重复消耗或触发风控。
func (s *Server) executeChatWithFailover(ctx context.Context, requestedModel string, chatBody []byte, stickyKey string) ([]byte, *accounts.Account, error) {
	payload, acc, chunks, err := s.executeChatNonStreamViaStream(ctx, requestedModel, chatBody, stickyKey)
	if err == nil {
		return payload, acc, nil
	}
	if !isNotAcceptableUpstreamError(err) && (chunks == 0 || isClientUpstreamError(err)) {
		if s.logger != nil {
			s.logger.Warn("Gateway", "非流式内部流式聚合未成功（chunks=%d err=%v），回退直接非流式请求", chunks, err)
		}
		return s.executeChatDirectWithFailover(ctx, requestedModel, chatBody, stickyKey)
	}
	return nil, nil, err
}

func isNotAcceptableUpstreamError(err error) bool {
	var uerr *protocol.UpstreamError
	if errors.As(err, &uerr) && uerr != nil {
		return uerr.HTTPStatus == http.StatusNotAcceptable && uerr.Kind == protocol.ErrorKindClient
	}
	return false
}

func outboundChannelLabel(decision protocol.ThinkingDecision) string {
	if decision.UseAnthropicDisable {
		return "anthropic-nothink"
	}
	if decision.UpstreamEffort != "" {
		if decision.HideReasoning {
			return fmt.Sprintf("openai(mode=%s,effort=%s,hide=true)", decision.EffectiveMode, decision.UpstreamEffort)
		}
		return fmt.Sprintf("openai(mode=%s,effort=%s)", decision.EffectiveMode, decision.UpstreamEffort)
	}
	return fmt.Sprintf("openai(mode=%s)", decision.EffectiveMode)
}

func (s *Server) prepareOutboundRequestBody(target accounts.RouteTarget, chatBody []byte, level protocol.SanitizeLevel) (protocol.ThinkingDecision, []byte, error) {
	policy := s.buildThinkingPolicy(target)
	decision := protocol.ResolveThinkingDecision(chatBody, target.UpstreamModel, policy)
	prepOpts := protocol.PrepareOptions{
		TargetModel:     target.UpstreamModel,
		MaxOutputTokens: target.MaxOutputTokens,
		Level:           level,
	}
	if decision.UseAnthropicDisable {
		anthBody, err := translator.OpenAIToAnthropicRequestWithOptions(chatBody, prepOpts, true)
		return decision, anthBody, err
	}
	withThinking := protocol.ApplyThinkingToOpenAIBody(chatBody, decision, policy.AllowClientOverride)
	outbound := protocol.PrepareOutboundChatBodyWithOptions(withThinking, prepOpts)
	return decision, outbound, nil
}

func (s *Server) callUpstreamDirect(ctx context.Context, client *http.Client, baseURL, token string, target accounts.RouteTarget, chatBody []byte, level protocol.SanitizeLevel) ([]byte, protocol.ThinkingDecision, []byte, error) {
	decision, outboundBody, convErr := s.prepareOutboundRequestBody(target, chatBody, level)
	if convErr != nil {
		return nil, decision, outboundBody, convErr
	}
	if decision.UseAnthropicDisable {
		anthResp, errAnth := protocol.AnthropicMessages(ctx, client, protocol.ChatRequest{
			BaseURL:     baseURL,
			Token:       token,
			Model:       target.UpstreamModel,
			Body:        outboundBody,
			PrePrepared: true,
		})
		if errAnth != nil {
			return nil, decision, outboundBody, errAnth
		}
		respBytes, errConv := translator.AnthropicToOpenAIResponse(anthResp, target.UpstreamModel)
		return respBytes, decision, outboundBody, errConv
	}
	respBytes, errCall := protocol.ChatCompletion(ctx, client, protocol.ChatRequest{
		BaseURL:     baseURL,
		Token:       token,
		Model:       target.UpstreamModel,
		Body:        outboundBody,
		PrePrepared: true,
	})
	if errCall == nil && decision.HideReasoning {
		respBytes = stripReasoningFromOpenAIResponse(respBytes)
	}
	return respBytes, decision, outboundBody, errCall
}

func (s *Server) callUpstreamStream(ctx context.Context, client *http.Client, baseURL, token string, target accounts.RouteTarget, chatBody []byte, level protocol.SanitizeLevel) (*http.Response, protocol.ThinkingDecision, []byte, error) {
	decision, outboundBody, convErr := s.prepareOutboundRequestBody(target, chatBody, level)
	if convErr != nil {
		return nil, decision, outboundBody, convErr
	}
	if decision.UseAnthropicDisable {
		anthResp, errAnth := protocol.AnthropicMessagesStream(ctx, client, protocol.ChatRequest{
			BaseURL:     baseURL,
			Token:       token,
			Model:       target.UpstreamModel,
			Body:        outboundBody,
			PrePrepared: true,
		})
		if errAnth != nil {
			return nil, decision, outboundBody, errAnth
		}
		anthResp.Body = translator.WrapAnthropicSSEAsOpenAI(anthResp.Body, target.UpstreamModel)
		return anthResp, decision, outboundBody, nil
	}
	resp, errCall := protocol.ChatCompletionStream(ctx, client, protocol.ChatRequest{
		BaseURL:     baseURL,
		Token:       token,
		Model:       target.UpstreamModel,
		Body:        outboundBody,
		PrePrepared: true,
	})
	if errCall == nil && decision.HideReasoning {
		resp.Body = stripReasoningFromOpenAISSE(resp.Body)
	}
	return resp, decision, outboundBody, errCall
}

// logClientErrorAndDecide406 打印基于真实出站体的客户端错误诊断摘要：
//   - 首轮（SanitizeStandard）遇 406 时返回 shouldRetry=true，通知外层切换至 SanitizeAggressive 原账号重试，
//     且暂不污染账号失败统计；
//   - 深度清洗后（SanitizeAggressive）仍遇 406 时将清洗前/常规出站/深度出站三阶段请求包落盘留存。
func (s *Server) logClientErrorAndDecide406(
	acc *accounts.Account,
	target accounts.RouteTarget,
	requestedModel string,
	stream bool,
	decision protocol.ThinkingDecision,
	uerr *protocol.UpstreamError,
	rawInbound []byte,
	firstOutbound []byte,
	currentOutbound []byte,
	level protocol.SanitizeLevel,
) bool {
	channel := outboundChannelLabel(decision)
	is406 := uerr.HTTPStatus == http.StatusNotAcceptable && uerr.Kind == protocol.ErrorKindClient
	if uerr.Kind == protocol.ErrorKindClient && s.logger != nil {
		stripped := protocol.StrippedInboundFields(rawInbound)
		strippedHint := ""
		if len(stripped) > 0 {
			strippedHint = fmt.Sprintf(" 已剥离入站噪声字段=%v", stripped)
		}
		s.logger.Warn("Gateway", "账号 [%s] (%s) 客户端类错误(HTTP %d, 通道=%s, 清洗档=%d) 真实出站摘要: %s%s",
			acc.Cred.DisplayLabel(), target.Region, uerr.HTTPStatus, channel, level, summarizeChatBody(currentOutbound), strippedHint)
	}
	if is406 && level == protocol.SanitizeStandard {
		if s.logger != nil {
			s.logger.Warn("Gateway", "账号 [%s] 上游 406(通道=%s)，切入深度清洗档位原账号重试（首轮不计入账号失败）",
				acc.Cred.DisplayLabel(), channel)
		}
		return true
	}
	if is406 && level == protocol.SanitizeAggressive {
		s.captureFinal406(
			acc.Cred.DisplayLabel(),
			string(target.Region),
			requestedModel,
			target.UpstreamModel,
			channel,
			stream,
			uerr,
			rawInbound,
			firstOutbound,
			currentOutbound,
		)
	}
	return false
}

// executeChatDirectWithFailover 直接向上游发 stream:false 的非流式请求
// （旧 executeChatWithFailover 的原实现，现仅作内部流式聚合失败时的回退）。
func (s *Server) executeChatDirectWithFailover(ctx context.Context, requestedModel string, chatBody []byte, stickyKey string) ([]byte, *accounts.Account, error) {
	targets, err := s.resolveRouteTargets(requestedModel)
	if err != nil {
		return nil, nil, err
	}

	retryCfg := s.cfgMgr.Get().Retry
	maxAttempts := max(1, retryCfg.MaxRetries+1)
	triedAccounts := make(map[string]bool)
	var lastErr error
	sanitizeLevel := protocol.SanitizeStandard
	var firstOutbound406 []byte

	for attempt := 0; attempt < maxAttempts; attempt++ {
		acc, target, ok := s.pickNextAccount(targets, stickyKey, triedAccounts)
		if !ok {
			if lastErr != nil {
				return nil, nil, lastErr
			}
			return nil, nil, s.noReadyAccountError(targets, requestedModel)
		}
		triedAccounts[acc.ID] = true

		baseURL := s.baseURLFor(target.Region)
		client, errClient := s.proxyMgr.ClientForAccount(acc.ID, string(target.Region), 10*time.Minute)
		if errClient != nil {
			lastErr = &protocol.UpstreamError{
				HTTPStatus: http.StatusBadGateway,
				Kind:       protocol.ErrorKindTransient,
				Message:    "代理出口不可用: " + errClient.Error(),
			}
			if s.logger != nil {
				s.logger.Warn("Gateway", "账号 [%s] 代理出口不可用，自动切号: %v", acc.Cred.DisplayLabel(), errClient)
			}
			continue
		}
		respBytes, decision, outboundBody, errCall := s.callUpstreamDirect(ctx, client, baseURL, acc.Cred.AccessToken, target, chatBody, sanitizeLevel)
		if errCall == nil {
			s.pool.ReportSuccess(acc.ID)
			return respBytes, acc, nil
		}

		lastErr = errCall
		var uerr *protocol.UpstreamError
		if errors.As(errCall, &uerr) {
			if s.logClientErrorAndDecide406(acc, target, requestedModel, false, decision, uerr, chatBody, firstOutbound406, outboundBody, sanitizeLevel) {
				firstOutbound406 = outboundBody
				sanitizeLevel = protocol.SanitizeAggressive
				// 406 属请求内容风控而非账号故障：不污染账号失败统计，且释放名额确保单账号/末号场景也能发起深度清洗重试
				delete(triedAccounts, acc.ID)
				attempt--
				continue
			}
			s.pool.ReportErrorForModel(acc.ID, target.UpstreamModel, uerr)
			if s.logger != nil {
				s.logger.Warn("Gateway", "账号 [%s] (%s) 调用模型 %s 失败 [%s]: %s",
					acc.Cred.DisplayLabel(), target.Region, target.UpstreamModel, uerr.Kind, uerr.Message)
			}
			if !uerr.ShouldFailover() {
				return nil, nil, uerr
			}
			// 还有候选账号可切号时，限流/积分不足/失效立即切号；仅在瞬态网络错误或重试时短暂退避
			if attempt+1 < maxAttempts {
				if uerr.Kind == protocol.ErrorKindTransient {
					if !sleepWithContext(ctx, calcBackoff(attempt, retryCfg, uerr.RetryAfter)) {
						return nil, nil, ctx.Err()
					}
				}
				continue
			}
		}
		return nil, nil, lastErr
	}
	return nil, nil, lastErr
}

// executeChatStreamWithFailover 执行带短时会话粘性与自动切号故障转移的流式 SSE 请求。
func (s *Server) executeChatStreamWithFailover(ctx context.Context, requestedModel string, chatBody []byte, stickyKey string) (*http.Response, *accounts.Account, error) {
	targets, err := s.resolveRouteTargets(requestedModel)
	if err != nil {
		return nil, nil, err
	}

	retryCfg := s.cfgMgr.Get().Retry
	maxAttempts := max(1, retryCfg.MaxRetries+1)
	triedAccounts := make(map[string]bool)
	var lastErr error
	sanitizeLevel := protocol.SanitizeStandard
	var firstOutbound406 []byte

	for attempt := 0; attempt < maxAttempts; attempt++ {
		acc, target, ok := s.pickNextAccount(targets, stickyKey, triedAccounts)
		if !ok {
			if lastErr != nil {
				return nil, nil, lastErr
			}
			return nil, nil, s.noReadyAccountError(targets, requestedModel)
		}
		triedAccounts[acc.ID] = true

		baseURL := s.baseURLFor(target.Region)
		client, errClient := s.proxyMgr.ClientForAccount(acc.ID, string(target.Region), 0)
		if errClient != nil {
			lastErr = &protocol.UpstreamError{
				HTTPStatus: http.StatusBadGateway,
				Kind:       protocol.ErrorKindTransient,
				Message:    "代理出口不可用: " + errClient.Error(),
			}
			if s.logger != nil {
				s.logger.Warn("Gateway", "账号 [%s] 流式代理出口不可用，自动切号: %v", acc.Cred.DisplayLabel(), errClient)
			}
			continue
		}
		resp, decision, outboundBody, errCall := s.callUpstreamStream(ctx, client, baseURL, acc.Cred.AccessToken, target, chatBody, sanitizeLevel)
		if errCall == nil {
			s.pool.ReportSuccess(acc.ID)
			return resp, acc, nil
		}

		lastErr = errCall
		var uerr *protocol.UpstreamError
		if errors.As(errCall, &uerr) {
			if s.logClientErrorAndDecide406(acc, target, requestedModel, true, decision, uerr, chatBody, firstOutbound406, outboundBody, sanitizeLevel) {
				firstOutbound406 = outboundBody
				sanitizeLevel = protocol.SanitizeAggressive
				delete(triedAccounts, acc.ID)
				attempt--
				continue
			}
			s.pool.ReportErrorForModel(acc.ID, target.UpstreamModel, uerr)
			if s.logger != nil {
				s.logger.Warn("Gateway", "账号 [%s] (%s) 流式调用模型 %s 失败 [%s]: %s",
					acc.Cred.DisplayLabel(), target.Region, target.UpstreamModel, uerr.Kind, uerr.Message)
			}
			if !uerr.ShouldFailover() {
				return nil, nil, uerr
			}
			if attempt+1 < maxAttempts {
				if uerr.Kind == protocol.ErrorKindTransient {
					if !sleepWithContext(ctx, calcBackoff(attempt, retryCfg, uerr.RetryAfter)) {
						return nil, nil, ctx.Err()
					}
				}
				continue
			}
		}
		return nil, nil, lastErr
	}
	return nil, nil, lastErr
}

// resolveRouteTargets 解析路由目标；账号池无有效账号时按 503 瞬态错误返回，避免被误判为模型不存在。
func (s *Server) resolveRouteTargets(requestedModel string) ([]accounts.RouteTarget, error) {
	targets, err := s.router.ResolveTargets(requestedModel)
	if err != nil {
		status := http.StatusBadRequest
		kind := protocol.ErrorKindClient
		if errors.Is(err, accounts.ErrNoActiveAccount) {
			status = http.StatusServiceUnavailable
			kind = protocol.ErrorKindTransient
		}
		return nil, &protocol.UpstreamError{HTTPStatus: status, Kind: kind, Message: err.Error()}
	}
	return targets, nil
}

// noReadyAccountError 在切号候选耗尽时区分「模型额度冷却」与「账号暂不可用」。
func (s *Server) noReadyAccountError(targets []accounts.RouteTarget, requestedModel string) error {
	for _, target := range targets {
		if remain, cooling := s.pool.ModelQuotaCooldown(target.UpstreamModel); cooling {
			secs := int(remain.Seconds()) + 1
			return &protocol.UpstreamError{
				HTTPStatus: http.StatusPaymentRequired,
				Kind:       protocol.ErrorKindHardCredit,
				Message:    fmt.Sprintf("模型 %s 上游免费额度已耗尽，预计 %d 秒后自动重试", requestedModel, secs),
				RetryAfter: remain,
			}
		}
	}
	return &protocol.UpstreamError{
		HTTPStatus: http.StatusServiceUnavailable,
		Kind:       protocol.ErrorKindTransient,
		Message:    fmt.Sprintf("模型 %s 暂无可用就绪账号（请检查账号池状态或稍后重试）", requestedModel),
	}
}

func (s *Server) pickNextAccount(targets []accounts.RouteTarget, stickyKey string, exclude map[string]bool) (*accounts.Account, accounts.RouteTarget, bool) {
	if stickyKey != "" && len(targets) > 1 {
		if stickyRegion, ok := s.pool.StickyAccountRegion(stickyKey, exclude); ok {
			for _, target := range targets {
				if target.Region == stickyRegion {
					if acc, acquired := s.pool.AcquireStickyForModel(target.Region, stickyKey, exclude, target.UpstreamModel); acquired {
						return acc, target, true
					}
				}
			}
		}
	}
	for _, target := range targets {
		if acc, ok := s.pool.AcquireStickyForModel(target.Region, stickyKey, exclude, target.UpstreamModel); ok {
			return acc, target, true
		}
	}
	return nil, accounts.RouteTarget{}, false
}

// scanSSEData 逐行读取上游 SSE 数据流并回调每条 data 载荷。
func scanSSEData(body io.Reader, onData func([]byte) bool) {
	reader := bufio.NewReaderSize(body, 64*1024)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if bytes.HasPrefix(trimmed, []byte("data:")) {
				payload := bytes.TrimSpace(trimmed[5:])
				if len(payload) > 0 {
					if !onData(payload) {
						return
					}
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func writeOpenAIError(w http.ResponseWriter, status int, errType, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"message": message,
			"type":    errType,
		},
	})
}

func classifyOpenAIUpstreamError(err error) (int, string, string) {
	var uerr *protocol.UpstreamError
	if errors.As(err, &uerr) {
		status := uerr.HTTPStatus
		if status <= 0 {
			status = http.StatusBadGateway
		}
		return status, string(uerr.Kind), uerr.Message
	}
	return http.StatusBadGateway, "upstream_error", err.Error()
}

func writeOpenAIUpstreamError(w http.ResponseWriter, err error) {
	status, errType, msg := classifyOpenAIUpstreamError(err)
	writeOpenAIError(w, status, errType, msg)
}

func writeOpenAIUpstreamErrorWithHB(hb *jsonHeartbeat, err error) {
	status, errType, msg := classifyOpenAIUpstreamError(err)
	hb.WriteJSONObject(status, map[string]any{
		"error": map[string]any{
			"message": msg,
			"type":    errType,
		},
	})
}

// stripReasoningFromOpenAIResponse 从非流式 OpenAI Chat Completions 响应中移除 reasoning_content / reasoning 字段。
func stripReasoningFromOpenAIResponse(raw []byte) []byte {
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return raw
	}
	choices, ok := payload["choices"].([]any)
	if !ok {
		return raw
	}
	changed := false
	for _, chRaw := range choices {
		ch, ok := chRaw.(map[string]any)
		if !ok {
			continue
		}
		if msg, ok := ch["message"].(map[string]any); ok {
			for _, k := range []string{"reasoning_content", "reasoning"} {
				if _, exists := msg[k]; exists {
					delete(msg, k)
					changed = true
				}
			}
		}
	}
	if !changed {
		return raw
	}
	out, err := json.Marshal(payload)
	if err != nil {
		return raw
	}
	return out
}

// stripReasoningFromOpenAISSE 包装上游 OpenAI SSE 流，过滤掉强制思考模型（GLM-5.3/5.4）在 low 档下的思考过程字段。
// 覆盖全部三入口（/v1/chat/completions、/v1/responses、/v1/messages）的流式与内部流式聚合非流式路径。
func stripReasoningFromOpenAISSE(upstream io.ReadCloser) io.ReadCloser {
	pr, pw := io.Pipe()
	go func() {
		defer func() { _ = upstream.Close() }()
		defer func() { _ = pw.Close() }()

		reader := bufio.NewReaderSize(upstream, 64*1024)
		for {
			line, err := reader.ReadBytes('\n')
			if len(line) > 0 {
				trimmed := bytes.TrimSpace(line)
				if bytes.HasPrefix(trimmed, []byte("data:")) {
					payloadBytes := bytes.TrimSpace(trimmed[5:])
					if bytes.Equal(payloadBytes, []byte("[DONE]")) {
						if _, wErr := pw.Write([]byte("data: [DONE]\n\n")); wErr != nil {
							return
						}
					} else if len(payloadBytes) > 0 {
						filtered, keep := filterOpenAISSEChunkReasoning(payloadBytes)
						if keep {
							if _, wErr := pw.Write([]byte("data: ")); wErr != nil {
								return
							}
							if _, wErr := pw.Write(filtered); wErr != nil {
								return
							}
							if _, wErr := pw.Write([]byte("\n\n")); wErr != nil {
								return
							}
						}
					}
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return pr
}

// filterOpenAISSEChunkReasoning 删除单个 OpenAI SSE JSON 帧中的 delta.reasoning_content / delta.reasoning；
// 若删完后该帧不含任何 content、role、tool_calls、finish_reason 或 usage，则返回 keep=false 跳过空帧。
func filterOpenAISSEChunkReasoning(raw []byte) ([]byte, bool) {
	var chunk map[string]any
	if err := json.Unmarshal(raw, &chunk); err != nil {
		return raw, true
	}
	choices, ok := chunk["choices"].([]any)
	if !ok {
		return raw, true
	}
	hadReasoning := false
	hasMeaningful := chunk["usage"] != nil
	for _, chRaw := range choices {
		ch, ok := chRaw.(map[string]any)
		if !ok {
			continue
		}
		if fr, _ := ch["finish_reason"].(string); fr != "" {
			hasMeaningful = true
		}
		if delta, ok := ch["delta"].(map[string]any); ok {
			for _, k := range []string{"reasoning_content", "reasoning"} {
				if _, exists := delta[k]; exists {
					delete(delta, k)
					hadReasoning = true
				}
			}
			if c, _ := delta["content"].(string); c != "" {
				hasMeaningful = true
			}
			if role, _ := delta["role"].(string); role != "" {
				hasMeaningful = true
			}
			if tc, okTC := delta["tool_calls"].([]any); okTC && len(tc) > 0 {
				hasMeaningful = true
			}
		}
	}
	if !hadReasoning {
		return raw, true
	}
	if !hasMeaningful {
		return nil, false
	}
	out, err := json.Marshal(chunk)
	if err != nil {
		return raw, true
	}
	return out, true
}

func ensureStreamIncludeUsage(chatBody []byte) []byte {
	var payload map[string]any
	if err := json.Unmarshal(chatBody, &payload); err != nil {
		return chatBody
	}
	if raw, exists := payload["stream_options"]; !exists || raw == nil {
		payload["stream_options"] = map[string]any{"include_usage": true}
	} else if opts, ok := raw.(map[string]any); ok {
		if _, hasInclude := opts["include_usage"]; !hasInclude {
			opts["include_usage"] = true
		} else {
			return chatBody
		}
	} else {
		return chatBody
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return chatBody
	}
	return encoded
}

func accountUsageMeta(acc *accounts.Account) (region string, label string) {
	if acc == nil {
		return "", ""
	}
	return string(acc.Cred.Region), acc.Cred.DisplayLabel()
}

func (s *Server) wrapStreamForUsage(body io.ReadCloser, model string, acc *accounts.Account, clientProto usage.APIProtocol) io.ReadCloser {
	if s.usage == nil || body == nil {
		return body
	}
	region, label := accountUsageMeta(acc)
	// executeChatStreamWithFailover 统一产出 OpenAI Chat SSE（含 zai_auto 内部 Anthropic 0 思考转换流）
	return usage.WrapReadCloser(body, usage.ProtocolOpenAIChat, func(snap usage.UsageSnapshot, _ bool) {
		if snap.HasUsage {
			s.usage.RecordUsage(model, region, label, string(clientProto), snap.InputTokens, snap.OutputTokens, snap.CachedTokens, snap.TotalTokens)
		}
	})
}

func (s *Server) recordNonStreamUsage(payload []byte, model string, acc *accounts.Account, clientProto usage.APIProtocol) {
	if s.usage == nil || len(payload) == 0 {
		return
	}
	sniffer := usage.NewSSESniffer(usage.ProtocolOpenAIChat)
	sniffer.ParseJSONPayload(payload)
	snap := sniffer.Snapshot()
	if snap.HasUsage {
		region, label := accountUsageMeta(acc)
		s.usage.RecordUsage(model, region, label, string(clientProto), snap.InputTokens, snap.OutputTokens, snap.CachedTokens, snap.TotalTokens)
	}
}
