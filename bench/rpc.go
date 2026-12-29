// The application for calls with gRPC: one message of 100 bytes as the answer.
package main

import (
	"io"
	"net/http"
	"os"
)

func main() {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	answer := append([]byte{0, 0, 0, 0, 100}, make([]byte, 100)...)
	server := &http.Server{Addr: "127.0.0.1:" + os.Args[1], Protocols: protocols, HTTP2: &http.HTTP2Config{MaxConcurrentStreams: 1000},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Trailer", "Grpc-Status")
			w.Write(answer)
			w.Header().Set("Grpc-Status", "0")
		})}
	panic(server.ListenAndServe())
}
