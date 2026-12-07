package plugin

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestHookChild(t *testing.T) {
	socket := os.Getenv("AIRLOCK_HOOK_SOCKET")
	if socket == "" {
		return
	}
	if os.Getenv("HOOK_GRANTED") != "fixture" || os.Getenv("HOOK_GLOBAL") != "" {
		os.Exit(2)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	server.RegisterService(&grpc.ServiceDesc{
		ServiceName: "airlock.hooks.v1.Hook",
		HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{
			{MethodName: "Describe", Handler: func(_ any, _ context.Context, _ func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
				return structpb.NewStruct(map[string]any{"version": "v1", "points": []any{"post_call", "audit_sink"}})
			}},
			{MethodName: "PostCall", Handler: func(_ any, _ context.Context, decode func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
				var payload structpb.Struct
				if err := decode(&payload); err != nil {
					return nil, err
				}
				return structpb.NewStruct(map[string]any{"allow": payload.Fields["tool"].GetStringValue() == "fixture.read"})
			}},
			{MethodName: "AuditSink", Handler: func(_ any, _ context.Context, decode func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
				var payload structpb.Struct
				if err := decode(&payload); err != nil {
					return nil, err
				}
				if payload.Fields["tool"].GetStringValue() != "fixture.read" {
					return nil, errors.New("unexpected audit event")
				}
				return &emptypb.Empty{}, nil
			}},
		},
	}, struct{}{})
	if err := server.Serve(listener); err != nil {
		t.Fatal(err)
	}
}

func TestHooksGRPCProcess(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOOK_GLOBAL", "private")
	var p Loaded
	p.Metadata.Name = "fixture"
	p.Spec.Hooks = &HookSpec{Command: executable, Args: []string{"-test.run=^TestHookChild$"}, Points: []string{"post_call", "audit_sink"}}
	p.Secrets = Credentials{"HOOK_GRANTED": "fixture"}
	hook, err := StartHook(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer hook.Close()
	if err := hook.PostCall(t.Context(), "fixture.read", map[string]any{"data": "filtered"}); err != nil {
		t.Fatal(err)
	}
	if err := hook.PostCall(t.Context(), "fixture.denied", nil); err == nil {
		t.Fatal("hook rejection was ignored")
	}
	if err := hook.Write(t.Context(), broker.AuditEvent{Tool: "fixture.read"}); err != nil {
		t.Fatal(err)
	}
}
