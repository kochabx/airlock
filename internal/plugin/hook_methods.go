package plugin

// gRPC full method paths derived from api/hooks.proto (package airlock.hooks.v1,
// service Hook). Keep in sync with api/hooks.proto; regenerate with protoc when
// changing the service definition:
//
//	protoc --go_out=. --go_opt=paths=source_relative --go-grpc_out=. --go-grpc_opt=paths=source_relative api/hooks.proto
const (
	hookServiceName     = "airlock.hooks.v1.Hook"
	hookMethodDescribe  = "/" + hookServiceName + "/Describe"
	hookMethodPostCall  = "/" + hookServiceName + "/PostCall"
	hookMethodAuditSink = "/" + hookServiceName + "/AuditSink"
)
