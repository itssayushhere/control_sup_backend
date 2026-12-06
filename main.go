// ControlSup signaling server: authenticates devices, brokers pairing,
// and relays WebRTC offer/answer/ICE messages. No media passes through here.
package main

import (
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	addr := env("ADDR", ":8080")
	st, err := openStore(env("DB_PATH", "controlsup.db"))
	if err != nil {
		log.Fatal(err)
	}
	h := newHub(st)
	h.iceURLs = strings.Fields(strings.ReplaceAll(os.Getenv("ICE_URLS"), ",", " "))
	h.turnSecret = os.Getenv("TURN_SECRET")
	h.trustProxy = os.Getenv("TRUST_PROXY") == "true"
	srv := newServer(h)
	// Serving the web app from here keeps it same-origin with /ws; the websocket library rejects cross-origin browsers.
	if dir := os.Getenv("WEB_DIR"); dir != "" {
		srv.Handle("/", http.FileServer(http.Dir(dir)))
	}

	// Header and idle timeouts stop slow clients holding sockets open; websockets are hijacked, so no read/write timeout.
	hs := &http.Server{Addr: addr, Handler: srv, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	if cert := os.Getenv("TLS_CERT"); cert != "" {
		log.Printf("signaling server listening on %s (wss)", addr)
		log.Fatal(hs.ListenAndServeTLS(cert, os.Getenv("TLS_KEY")))
	}
	log.Printf("signaling server listening on %s (plain ws: put a TLS proxy in front, or set TLS_CERT/TLS_KEY)", addr)
	log.Fatal(hs.ListenAndServe())
}

// newServer wires the HTTP routes. Tests reuse it with httptest.
func newServer(h *hub) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /ws", h.serveWS)
	return mux
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
