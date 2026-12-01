// saml-gateway-auth adapts the existing SAML session service to Envoy ext_authz v3.
package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	auth "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func main() {
	timeout, err := time.ParseDuration(env("SAML_TIMEOUT", "2s"))
	if err != nil {
		slog.Error("invalid SAML_TIMEOUT")
		os.Exit(1)
	}
	adapter, err := newServer(env("SAML_STATUS_URL", "http://nginx-saml-proxy:5000"), os.Getenv("ALLOWED_HOSTS"), timeout)
	if err != nil {
		slog.Error("invalid configuration", "error", err)
		os.Exit(1)
	}
	listener, err := net.Listen("tcp", env("GRPC_ADDRESS", ":9000"))
	if err != nil {
		slog.Error("cannot listen", "error", err)
		os.Exit(1)
	}
	grpcServer := grpc.NewServer(grpc.MaxRecvMsgSize(256 * 1024))
	auth.RegisterAuthorizationServer(grpcServer, adapter)
	healthServer := health.NewServer()
	healthpb.RegisterHealthServer(grpcServer, healthServer)
	healthServer.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	probeServer := &http.Server{Addr: env("HEALTH_ADDRESS", ":8081"), Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	go func() {
		if err := probeServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("health server failed", "error", err)
			os.Exit(1)
		}
	}()
	go func() {
		if err := grpcServer.Serve(listener); err != nil {
			slog.Error("gRPC server failed", "error", err)
			os.Exit(1)
		}
	}()
	slog.Info("SAML Gateway adapter ready")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	healthServer.Shutdown()
	done := make(chan struct{})
	go func() { grpcServer.GracefulStop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		grpcServer.Stop()
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = probeServer.Shutdown(shutdown)
	adapter.client.CloseIdleConnections()
}
