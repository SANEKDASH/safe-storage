package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"safe-storage/internal/db"
	"safe-storage/internal/server"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	dbPath := flag.String("db", "sfs.db", "SQLite database file")
	dataDir := flag.String("data", "blobs", "directory for encrypted blobs")
	certFile := flag.String("cert", "", "TLS certificate file (enables HTTPS together with -key)")
	keyFile := flag.String("key", "", "TLS private key file")
	flag.Parse()

	if (*certFile == "") != (*keyFile == "") {
		log.Fatal("-cert and -key must be provided together")
	}

	var secret []byte
	if err := server.LoadSecret(&secret); err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Fatal(err)
	}
	var database *sql.DB
	if err := db.Open(*dbPath, &database); err != nil {
		log.Fatal(err)
	}
	defer database.Close()

	s := &server.Server{DB: database, Secret: secret, DataDir: *dataDir}
	s.InitLimiters()
	mux := http.NewServeMux()
	s.Routes(mux)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 * 1024,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.CleanupLimiters(10 * time.Minute)
			}
		}
	}()

	go func() {
		var err error
		if *certFile != "" {
			err = srv.ListenAndServeTLS(*certFile, *keyFile)
		} else {
			log.Print("Warning: TLS is disabled. Tokens travel unencrypted over HTTP.")
			err = srv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("server shutdown failed: %v", err)
	}
}
