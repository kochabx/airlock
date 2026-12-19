package a2a

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
)

func (g *Gateway) forwardDownstream(
	w http.ResponseWriter,
	r *http.Request,
	req *RPCRequest,
	agent *agentState,
	principal broker.Principal,
	target, traceID string,
	chain []string,
	decision broker.Decision,
	scrubOpts protocol.TextScrubOptions,
	streaming bool,
) {
	start := time.Now()
	fwdBytes, err := json.Marshal(req)
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, req.ID, -32700, "marshal error", nil)
		return
	}
	downURL, err := g.agentEndpoint(r.Context(), target, agent)
	if err != nil {
		writeRPCError(w, http.StatusBadGateway, req.ID, -32006, "verified A2A 1.0 endpoint unavailable", nil)
		return
	}
	ctx := r.Context()
	if !streaming {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, agent.timeout)
		defer cancel()
	}
	downReq, err := http.NewRequestWithContext(ctx, http.MethodPost, downURL, bytes.NewReader(fwdBytes))
	if err != nil {
		writeRPCError(w, http.StatusBadGateway, req.ID, -32000, "invalid downstream request", nil)
		return
	}
	downReq.Header.Set("Content-Type", "application/json")
	downReq.Header.Set(HeaderVersion, ProtocolVersion)
	if extensions := r.Header.Values("A2A-Extensions"); len(extensions) > 0 {
		downReq.Header["A2a-Extensions"] = extensions
	}
	if streaming {
		downReq.Header.Set("Accept", "text/event-stream")
	} else {
		downReq.Header.Set("Accept", "application/json")
	}
	downReq.Header.Set(HeaderDelegationChain, strings.Join(chain, ","))
	downReq.Header.Set(HeaderTraceID, traceID)

	var resp *http.Response
	err = protocol.WithSecretLease(r.Context(), g.Secrets, principal, agent.cfg.SecretRef, func(lease broker.SecretLease) error {
		if tok := protocol.LeaseToken(lease); tok != "" {
			downReq.Header.Set("Authorization", "Bearer "+tok)
		}
		var doErr error
		resp, doErr = agent.client.Do(downReq)
		if doErr != nil {
			return errDownstreamCall{doErr}
		}
		return nil
	})
	if err != nil {
		if _, ok := errors.AsType[errDownstreamCall](err); ok {
			g.recordAudit(r.Context(), a2aAuditEntry{
				principal: principal, target: target, traceID: traceID,
				decision: decision.Kind, outcome: broker.OutcomeDownstreamError,
				reason: "downstream_unreachable", ms: time.Since(start).Milliseconds(),
			})
			writeRPCError(w, http.StatusBadGateway, req.ID, -32000, "downstream agent error", nil)
			return
		}
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: decision.Kind, outcome: broker.OutcomeDownstreamError, reason: "secret_lease_failed",
		})
		writeRPCError(w, http.StatusBadGateway, req.ID, -32000, "credential lease failed", nil)
		return
	}
	defer resp.Body.Close()

	if streaming && resp.StatusCode == http.StatusOK && strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		if err := protocol.RecordForensics(g.Forensics, decision, traceID, map[string]any{
			"agent": target, "request": req, "response": "stream",
		}); err != nil {
			g.recordAudit(r.Context(), a2aAuditEntry{
				principal: principal, target: target, traceID: traceID,
				decision: decision.Kind, outcome: broker.OutcomeError, reason: "forensics_unavailable",
				ms: time.Since(start).Milliseconds(),
			})
			writeRPCError(w, http.StatusServiceUnavailable, req.ID, -32000, "forensic record unavailable", nil)
			return
		}
		g.forwardSSE(w, r, resp, req.ID, principal, target, traceID, decision, scrubOpts, start)
		return
	}
	g.forwardJSONResponse(w, r, resp, *req, principal, target, traceID, decision, scrubOpts, start)
}

type errDownstreamCall struct{ err error }

func (e errDownstreamCall) Error() string { return e.err.Error() }

func (g *Gateway) forwardJSONResponse(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	request RPCRequest,
	principal broker.Principal,
	target, traceID string,
	decision broker.Decision,
	scrubOpts protocol.TextScrubOptions,
	start time.Time,
) {
	reqID := request.ID
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxDownstreamPayload+1))
	ms := time.Since(start).Milliseconds()
	if err != nil || len(respBody) > maxDownstreamPayload {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: decision.Kind, outcome: broker.OutcomeDownstreamError,
			reason: "downstream_read_error", ms: ms,
		})
		writeRPCError(w, http.StatusBadGateway, reqID, -32000, "invalid downstream response", nil)
		return
	}

	var rpcResp RPCResponse
	if err := json.Unmarshal(respBody, &rpcResp); err != nil || !validResponse(rpcResp, request) || (resp.StatusCode >= 400 && rpcResp.Error == nil) {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: decision.Kind, outcome: broker.OutcomeDownstreamError,
			reason: "invalid_json_rpc", ms: ms,
		})
		writeRPCError(w, http.StatusBadGateway, reqID, -32006, "malformed downstream JSON-RPC", nil)
		return
	}

	var signals []string
	var ts protocol.TextScrubber
	if g.Scrub != nil && (rpcResp.Error != nil || rpcResp.Result != nil) {
		ts, err = g.Scrub.NewTextScrubber(r.Context(), scrubOpts)
		if err != nil {
			writeRPCError(w, http.StatusBadGateway, reqID, -32000, "egress scrub failed", nil)
			return
		}
	}
	if ts != nil && rpcResp.Error != nil {
		msg, sig, blocked := scrubAnyWith(ts, rpcResp.Error.Message)
		data, sig2, blocked2 := scrubAnyWith(ts, rpcResp.Error.Data)
		if blocked || blocked2 {
			outcome, reason := protocol.EgressWithhold(r.Context())
			g.recordAudit(r.Context(), a2aAuditEntry{principal: principal, target: target, traceID: traceID, decision: decision.Kind, outcome: outcome, reason: reason, ms: ms, signals: append(sig, sig2...)})
			writeRPCError(w, http.StatusBadGateway, reqID, -32000, "downstream error withheld by egress", nil)
			return
		}
		rpcResp.Error.Message, _ = msg.(string)
		rpcResp.Error.Data = data
		signals = append(signals, sig...)
		signals = append(signals, sig2...)
	}
	if ts != nil && rpcResp.Result != nil {
		var blocked bool
		var sig []string
		rpcResp.Result, sig, blocked = scrubAnyWith(ts, rpcResp.Result)
		signals = append(signals, sig...)
		if err != nil {
			writeRPCError(w, http.StatusBadGateway, reqID, -32000, "egress scrub failed", nil)
			return
		}
		if blocked {
			outcome, reason := protocol.EgressWithhold(r.Context())
			g.recordAudit(r.Context(), a2aAuditEntry{
				principal: principal, target: target, traceID: traceID,
				decision: decision.Kind, outcome: outcome,
				reason: reason, ms: ms, signals: signals,
			})
			writeRPCError(
				w, http.StatusForbidden, reqID, -32000,
				"response withheld by egress", map[string]any{"traceId": traceID, "reason": reason},
			)
			return
		}
	}

	outcome := broker.OutcomeSuccess
	reason := ""
	if rpcResp.Error != nil {
		outcome = broker.OutcomeDownstreamError
		reason = fmt.Sprintf("rpc_%d", rpcResp.Error.Code)
	}
	err = protocol.RecordAndAudit(
		r.Context(),
		g.Audit,
		g.Forensics,
		decision,
		traceID,
		map[string]any{"agent": target, "response": rpcResp},
		broker.AuditEvent{
			Time:         time.Now(),
			TraceID:      traceID,
			Principal:    principal.Subject,
			Agent:        principal.Agent,
			Tool:         driftUpstreamPrefix + target,
			Decision:     string(decision.Kind),
			Reason:       reason,
			Result:       outcome,
			DownstreamMS: ms,
			Injection:    signals,
			DLPFindings:  protocol.DLPFindings(r.Context()),
		},
	)
	g.countTask(r.Context(), target, outcome)
	if errors.Is(err, protocol.ErrForensicsUnavailable) {
		g.recordAudit(r.Context(), a2aAuditEntry{
			principal: principal, target: target, traceID: traceID,
			decision: decision.Kind, outcome: broker.OutcomeError, reason: "forensics_unavailable", ms: ms,
		})
		writeRPCError(w, http.StatusServiceUnavailable, reqID, -32000, "forensic record unavailable", nil)
		return
	}
	if err != nil {
		g.logger().Error("a2a audit write failed", "trace_id", traceID, "err", err)
		writeRPCError(w, http.StatusServiceUnavailable, reqID, -32000, "audit unavailable", nil)
		return
	}
	protocol.WriteJSON(w, resp.StatusCode, rpcResp)
}

func (g *Gateway) forwardSSE(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	requestID any,
	principal broker.Principal,
	target, traceID string,
	decision broker.Decision,
	scrubOpts protocol.TextScrubOptions,
	start time.Time,
) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	sf := &a2aStream{g: g, ctx: r.Context(), w: w, opts: scrubOpts, requestID: requestID, channels: map[string]*a2aChannel{}}
	sf.flusher, _ = w.(http.Flusher)
	readErr := sf.run(resp.Body)
	outcome := broker.OutcomeSuccess
	reason := ""
	switch {
	case sf.blocked:
		outcome, reason = sf.outcome, sf.reason
	case readErr != nil:
		outcome = broker.OutcomeDownstreamError
		reason = "stream_read_error"
	}
	g.recordAudit(r.Context(), a2aAuditEntry{
		principal: principal, target: target, traceID: traceID,
		decision: decision.Kind, outcome: outcome, reason: reason,
		ms: time.Since(start).Milliseconds(), signals: sf.signals,
	})
}

type a2aStream struct {
	g         *Gateway
	ctx       context.Context
	w         http.ResponseWriter
	flusher   http.Flusher
	opts      protocol.TextScrubOptions
	ts        protocol.TextScrubber
	requestID any
	channels  map[string]*a2aChannel
	order     []string
	signals   []string
	blocked   bool
	outcome   string
	reason    string
}

type a2aChannel struct {
	ss       protocol.StreamScrubber
	template map[string]any
}

func (s *a2aStream) emit(event, payload string) {
	_ = protocol.WriteSSEData(s.w, event, payload)
	if s.flusher != nil {
		s.flusher.Flush()
	}
}

func (s *a2aStream) withhold(outcome, reason string) {
	s.blocked = true
	s.outcome, s.reason = outcome, reason
	raw, _ := json.Marshal(RPCResponse{JSONRPC: "2.0", ID: s.requestID, Error: &RPCError{Code: -32000, Message: "withheld by egress", Data: map[string]string{"reason": reason}}})
	s.emit("", string(raw))
}

func (s *a2aStream) emitError(code int, message string) {
	raw, _ := json.Marshal(RPCResponse{JSONRPC: "2.0", ID: s.requestID, Error: &RPCError{Code: code, Message: message}})
	s.emit("", string(raw))
}

func (s *a2aStream) run(body io.Reader) error {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 0, 64*1024), maxDownstreamPayload)
	var data strings.Builder
	var taskID, contextID string
	first := true
	for scanner.Scan() {
		line := scanner.Text()
		if line != "" {
			if value, ok := strings.CutPrefix(line, "data:"); ok {
				if data.Len()+len(value)+1 > maxDownstreamPayload {
					s.emitError(-32006, "downstream event exceeds limit")
					return errors.New("downstream event exceeds limit")
				}
				data.WriteString(strings.TrimPrefix(value, " "))
				data.WriteByte('\n')
			}
			continue
		}
		if data.Len() == 0 {
			continue
		}
		payload := data.String()
		data.Reset()
		var doc map[string]any
		if json.Unmarshal([]byte(payload), &doc) != nil || !validStreamFrame(doc, s.requestID) {
			s.emitError(-32006, "invalid A2A 1.0 downstream event")
			return errors.New("invalid A2A 1.0 downstream event")
		}
		result, _ := doc["result"].(map[string]any)
		if doc["error"] == nil {
			if first {
				task, _ := result["task"].(map[string]any)
				taskID, _ = task["id"].(string)
				contextID, _ = task["contextId"].(string)
				if task == nil && result["message"] == nil {
					s.emitError(-32006, "stream must begin with a task or message")
					return errors.New("missing initial task or message")
				}
			} else {
				update, ok := result["artifactUpdate"].(map[string]any)
				if !ok {
					update, _ = result["statusUpdate"].(map[string]any)
				}
				if update["taskId"] != taskID || update["contextId"] != contextID {
					s.emitError(-32006, "stream update does not match its initial task")
					return errors.New("unexpected task update")
				}
			}
		}
		first = false
		done := doc["error"] != nil || terminalStreamResult(result)
		if s.g.Scrub == nil {
			s.emit("", payload)
			if done {
				return nil
			}
			continue
		}
		if done && doc["error"] == nil && s.flushAll() {
			return nil
		}
		if s.frame(doc) || done {
			return nil
		}
	}
	if err := scanner.Err(); err != nil {
		s.emitError(-32006, "downstream stream interrupted")
		return err
	}
	if data.Len() != 0 {
		s.emitError(-32006, "incomplete downstream event")
		return errors.New("incomplete downstream event")
	}
	s.flushAll()
	return nil
}

func (s *a2aStream) frame(doc map[string]any) bool {
	parts := artifactParts(doc)
	if result, _ := doc["result"].(map[string]any); len(parts) > 0 {
		update, _ := result["artifactUpdate"].(map[string]any)
		appendChunk, _ := update["append"].(bool)
		if !appendChunk {
			for _, part := range parts {
				delete(s.channels, part.channel)
				s.order = slices.DeleteFunc(s.order, func(name string) bool { return name == part.channel })
			}
		}
	}
	texts := make([]string, len(parts))
	for i, p := range parts {
		texts[i] = p.text
		p.set("")
	}
	if s.ts == nil {
		var err error
		s.ts, err = s.g.Scrub.NewTextScrubber(s.ctx, s.opts)
		if err != nil {
			s.withhold(broker.OutcomeDownstreamError, "stream_governance_error")
			return true
		}
	}
	gov, sig, blocked := scrubAnyWith(s.ts, doc)
	s.signals = append(s.signals, sig...)
	if blocked {
		s.withhold(protocol.EgressWithhold(s.ctx))
		return true
	}
	doc, _ = gov.(map[string]any)
	fresh := artifactParts(doc)
	if doc == nil || len(fresh) != len(parts) {
		s.withhold(broker.OutcomeDownstreamError, "stream_governance_error")
		return true
	}
	for i, p := range fresh {
		ch, err := s.channel(p.channel, doc)
		if err != nil {
			s.withhold(broker.OutcomeDownstreamError, "stream_governance_error")
			return true
		}
		out, _, sig, blocked := ch.ss.Write(texts[i])
		s.signals = append(s.signals, sig...)
		if blocked {
			s.withhold(protocol.EgressWithhold(s.ctx))
			return true
		}
		if result, _ := doc["result"].(map[string]any); isLastArtifactChunk(result) {
			tail, _, extraSignals, blocked := ch.ss.Flush()
			s.signals = append(s.signals, extraSignals...)
			if blocked {
				s.withhold(protocol.EgressWithhold(s.ctx))
				return true
			}
			out += tail
			delete(s.channels, p.channel)
			s.order = slices.DeleteFunc(s.order, func(name string) bool { return name == p.channel })
		}
		p.set(out)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		s.withhold(broker.OutcomeDownstreamError, "stream_governance_error")
		return true
	}
	s.emit("", string(raw))
	return false
}

func (s *a2aStream) channel(name string, doc map[string]any) (*a2aChannel, error) {
	ch := s.channels[name]
	if ch == nil {
		if len(s.channels) >= 256 {
			return nil, errors.New("too many SSE stream channels")
		}
		ss, err := s.g.Scrub.NewStreamScrubber(s.ctx, s.opts)
		if err != nil {
			return nil, err
		}
		if ss == nil {
			return nil, errors.New("stream scrubber unavailable")
		}
		ch = &a2aChannel{ss: ss}
		s.channels[name] = ch
		s.order = append(s.order, name)
	}
	if doc != nil {
		var clone map[string]any
		raw, _ := json.Marshal(doc)
		_ = json.Unmarshal(raw, &clone)
		ch.template = clone
	}
	return ch, nil
}

func (s *a2aStream) flushAll() bool {
	for _, name := range s.order {
		ch := s.channels[name]
		out, _, sig, blocked := ch.ss.Flush()
		s.signals = append(s.signals, sig...)
		if blocked {
			s.withhold(protocol.EgressWithhold(s.ctx))
			return true
		}
		if out == "" {
			continue
		}
		result, _ := ch.template["result"].(map[string]any)
		update, _ := result["artifactUpdate"].(map[string]any)
		update["append"] = true
		update["lastChunk"] = false
		for _, p := range artifactParts(ch.template) {
			if p.channel == name {
				p.set(out)
			} else {
				p.set("")
			}
		}
		raw, err := json.Marshal(ch.template)
		if err != nil {
			s.withhold(broker.OutcomeDownstreamError, "stream_governance_error")
			return true
		}
		s.emit("", string(raw))
	}
	clear(s.channels)
	s.order = nil
	return false
}

type textPart struct {
	channel string
	text    string
	set     func(string)
}

func artifactParts(doc map[string]any) []textPart {
	result, _ := doc["result"].(map[string]any)
	update, _ := result["artifactUpdate"].(map[string]any)
	artifact, _ := update["artifact"].(map[string]any)
	id, _ := artifact["artifactId"].(string)
	taskID, _ := update["taskId"].(string)
	if taskID == "" || id == "" {
		return nil
	}
	parts, _ := artifact["parts"].([]any)
	var out []textPart
	for i, p := range parts {
		pm, _ := p.(map[string]any)
		text, ok := pm["text"].(string)
		if !ok {
			continue
		}
		out = append(out, textPart{
			channel: "artifact:" + strconv.Quote(taskID) + ":" + strconv.Quote(id) + ":" + strconv.Itoa(i),
			text:    text,
			set:     func(v string) { pm["text"] = v },
		})
	}
	return out
}
