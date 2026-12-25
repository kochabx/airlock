package a2a

import (
	"context"
	"errors"
)

func (g *Gateway) agentEndpoint(ctx context.Context, name string, agent *agentState) (string, error) {
	agent.mu.RLock()
	card := agent.card
	agent.mu.RUnlock()
	if len(card.SupportedInterfaces) == 0 {
		g.checkCard(ctx, name, agent)
		agent.mu.RLock()
		card = agent.card
		agent.mu.RUnlock()
	}
	if agent.isPaused() {
		return "", errors.New("downstream card is paused")
	}
	return card.endpoint(agent.cfg.Endpoint)
}

func validateParams(req RPCRequest, send bool) error {
	if _, legacy := req.Params["agent"]; legacy {
		return errors.New("select an agent using /a2a/{agent}")
	}
	if send {
		message, _ := req.Params["message"].(map[string]any)
		if !validMessage(message) {
			return errors.New("message requires messageId, ROLE_USER or ROLE_AGENT, and A2A 1.0 parts")
		}
	} else {
		if id, _ := req.Params["id"].(string); id == "" {
			return errors.New("id is required")
		}
	}
	return nil
}

func validMessage(message map[string]any) bool {
	id, _ := message["messageId"].(string)
	role, _ := message["role"].(string)
	return id != "" && (role == "ROLE_USER" || role == "ROLE_AGENT") && validParts(message["parts"])
}

func validParts(value any) bool {
	parts, ok := value.([]any)
	if !ok || len(parts) == 0 {
		return false
	}
	for _, item := range parts {
		part, ok := item.(map[string]any)
		if !ok {
			return false
		}
		for _, key := range []string{"kind", "type", "file"} {
			if _, found := part[key]; found {
				return false
			}
		}
		kinds := 0
		for _, key := range []string{"text", "data", "url", "raw"} {
			if value, found := part[key]; found {
				if key != "data" {
					if _, ok := value.(string); !ok {
						return false
					}
				}
				kinds++
			}
		}
		if kinds != 1 {
			return false
		}
	}
	return true
}

func validTask(task map[string]any) bool {
	id, _ := task["id"].(string)
	contextID, _ := task["contextId"].(string)
	status, _ := task["status"].(map[string]any)
	state, _ := status["state"].(string)
	switch state {
	case "TASK_STATE_SUBMITTED", "TASK_STATE_WORKING", "TASK_STATE_COMPLETED", "TASK_STATE_FAILED",
		"TASK_STATE_CANCELED", "TASK_STATE_INPUT_REQUIRED", "TASK_STATE_REJECTED", "TASK_STATE_AUTH_REQUIRED":
	default:
		return false
	}
	if message, exists := status["message"]; exists {
		value, _ := message.(map[string]any)
		if !validMessage(value) {
			return false
		}
	}
	for _, key := range []string{"artifacts", "history"} {
		if values, exists := task[key]; exists {
			items, ok := values.([]any)
			if !ok {
				return false
			}
			for _, item := range items {
				obj, _ := item.(map[string]any)
				if key == "history" && !validMessage(obj) || key == "artifacts" && !validArtifact(obj) {
					return false
				}
			}
		}
	}
	return id != "" && contextID != ""
}

func validArtifact(obj map[string]any) bool {
	id, _ := obj["artifactId"].(string)
	return id != "" && validParts(obj["parts"])
}

func validResponse(resp RPCResponse, request RPCRequest) bool {
	if resp.JSONRPC != "2.0" || !sameRPCID(resp.ID, request.ID) {
		return false
	}
	if resp.Error != nil {
		return resp.Result == nil
	}
	result, ok := resp.Result.(map[string]any)
	if !ok {
		return false
	}
	switch request.Method {
	case "SendMessage":
		return validStreamResult(result, false)
	case "GetTask", "CancelTask":
		return validTask(result)
	}
	return false
}

func validStreamResult(result map[string]any, updates bool) bool {
	if len(result) != 1 {
		return false
	}
	if message, ok := result["message"].(map[string]any); ok {
		return validMessage(message)
	}
	if task, ok := result["task"].(map[string]any); ok {
		return validTask(task)
	}
	if !updates {
		return false
	}
	if update, ok := result["artifactUpdate"].(map[string]any); ok {
		id, _ := update["taskId"].(string)
		ctx, _ := update["contextId"].(string)
		artifact, _ := update["artifact"].(map[string]any)
		return id != "" && ctx != "" && validArtifact(artifact)
	}
	if status, ok := result["statusUpdate"].(map[string]any); ok {
		return validTask(map[string]any{"id": status["taskId"], "contextId": status["contextId"], "status": status["status"]})
	}
	return false
}

func validStreamFrame(doc map[string]any, requestID any) bool {
	if doc["jsonrpc"] != "2.0" || !sameRPCID(doc["id"], requestID) {
		return false
	}
	if rpcErr, ok := doc["error"].(map[string]any); ok {
		_, hasMessage := rpcErr["message"].(string)
		_, hasCode := rpcErr["code"].(float64)
		return hasMessage && hasCode && doc["result"] == nil
	}
	result, _ := doc["result"].(map[string]any)
	return validStreamResult(result, true)
}

func sameRPCID(received, expected any) bool {
	switch id := expected.(type) {
	case string:
		return received == id
	case float64:
		return received == id
	default:
		return false
	}
}

func terminalStreamResult(result map[string]any) bool {
	if result["message"] != nil {
		return true
	}
	for _, key := range []string{"statusUpdate", "task"} {
		obj, _ := result[key].(map[string]any)
		status, _ := obj["status"].(map[string]any)
		switch status["state"] {
		case "TASK_STATE_COMPLETED", "TASK_STATE_FAILED", "TASK_STATE_CANCELED", "TASK_STATE_REJECTED":
			return true
		}
	}
	return false
}

func isLastArtifactChunk(result map[string]any) bool {
	update, _ := result["artifactUpdate"].(map[string]any)
	last, _ := update["lastChunk"].(bool)
	return last
}
