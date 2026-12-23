package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/avaargsh/agent-decision/internal/api"
	"github.com/avaargsh/agent-decision/internal/decision"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	trusted := flag.String("trusted-turn-config", "", "owner-private isolated local trusted-turn configuration (explicit opt-in)")
	source := flag.String("trusted-source-config", "", "owner-private isolated source collection or read configuration (explicit opt-in)")
	port := flag.Int("port", 8080, "loopback HTTP port (0 chooses a free port)")
	flag.Parse()
	if *port < 0 || *port > 65535 || flag.NArg() != 0 || (*trusted != "" && *source != "") {
		log.Fatal("usage: agent-decision [-port 0..65535] [-trusted-turn-config FILE | -trusted-source-config FILE]")
	}

	if *source != "" {
		if err := runTrustedSource(ctx, *source, *port, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(*port))
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("cannot listen on %s (choose another --port): %v", addr, err)
	}
	defer listener.Close()

	server := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	var guardServer *http.Server
	var guardListener net.Listener
	if *trusted != "" {
		config, err := startTrustedTurn(ctx, *trusted)
		if err != nil {
			log.Fatal(err)
		}
		defer config.Close()
		server.Handler, server.TLSConfig = config.Turn, config.TurnTLS
		if config.Guard != nil {
			guardListener, err = net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(config.GuardPort)))
			if err != nil {
				log.Fatal("cannot bind isolated Guard plan listener")
			}
			defer guardListener.Close()
			guardServer = &http.Server{Handler: config.Guard, TLSConfig: config.GuardTLS, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8192}
			log.Printf("agent-decision trusted local Guard plan ready on %s", guardListener.Addr())
		}
		server.ReadTimeout = 5 * time.Second
		server.WriteTimeout = 45 * time.Second
		server.MaxHeaderBytes = 8192
		log.Printf("agent-decision trusted local turn ready on %s", listener.Addr())
	} else {
		// The default stays fail-closed with no trusted authority.
		server.Handler = api.NewHandler(decision.NewService(decision.NewMemoryStore(), nil), nil)
		log.Printf("agent-decision dev server on %s; decision calls fail closed until auth and ACP verification are configured", listener.Addr())
	}
	served := make(chan error, 2)
	if guardServer != nil {
		go func() { served <- guardServer.ServeTLS(guardListener, "", "") }()
	}
	go func() {
		if server.TLSConfig != nil {
			served <- server.ServeTLS(listener, "", "")
			return
		}
		served <- server.Serve(listener)
	}()
	var serveErr error
	select {
	case serveErr = <-served:
	case <-ctx.Done():
	}
	drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range []*http.Server{server, guardServer} {
		if s == nil {
			continue
		}
		if err := s.Shutdown(drain); err != nil {
			_ = s.Close()
			if serveErr == nil {
				serveErr = err
			}
		}
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		log.Fatal("Decision listener stopped unexpectedly")
	}
}
