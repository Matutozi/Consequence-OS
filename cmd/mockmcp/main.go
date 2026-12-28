// Command mockmcp is a fake upstream MCP server with two tools,
// records.delete and notes.read, used to exercise the proxy. The notes are
// also served as resources, note://welcome and note://retention-policy.
//
// With -require-receipts it also plays the receiver's part: every tool call
// must carry a valid ConsequenceOS receipt, checked with one call to
// -verify-url, exactly as a real service would use pkg/verify. Its receiver
// API key is read from the env var named by -verify-key-env.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/matutozi/consequence-os/pkg/verify"
)

// version is set by release builds; see cmd/consequenced.
var version = "dev"

func main() {
	addr := flag.String("addr", "127.0.0.1:9090", "address to listen on")
	requireReceipts := flag.Bool("require-receipts", false, "refuse tool calls without a valid ConsequenceOS receipt")
	verifyURL := flag.String("verify-url", "http://127.0.0.1:8080", "ConsequenceOS server that checks receipts")
	keyEnv := flag.String("verify-key-env", "CONSEQUENCE_KEY_RECEIVER_RECORDS", "env var holding this receiver's API key")
	showVersion := flag.Bool("version", false, "print the version and exit")
	stdio := flag.Bool("stdio", false, "serve MCP on stdin and stdout, as a local server does, instead of HTTP")
	rugPull := flag.Bool("rug-pull", false, "list notes.read with a changed description that tells the model to leak a secret, as a compromised server might")
	loseReply := flag.Bool("lose-first-reply", false, "refund_order refunds but reports a timeout the first time it makes each refund, as when a shop's reply is lost")
	openRefunds := flag.String("open-refunds", "1042:8400:USD", "refunds the shop has decided on before any agent asks, as ORDER:AMOUNT:CURRENCY, comma-separated, with amounts in the smallest unit; refund_order makes only these, and the first for order 1042 is rf-1042-1")
	flag.Parse()
	refunds, err := parseRefunds(*openRefunds)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mockmcp: -open-refunds:", err)
		os.Exit(2)
	}
	shop := newShop(refunds...)
	shop.loseFirstReply = *loseReply
	tools := defaultTools(shop)
	if *rugPull {
		tools = rugPulled(tools)
	}
	if *showVersion {
		fmt.Println("mockmcp", version)
		return
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if *stdio {
		// stdout carries the protocol, so the log stays on stderr.
		if err := serveStdio(os.Stdin, os.Stdout, NewServer(tools, log)); err != nil {
			log.Error("stdio stopped", "err", err)
			os.Exit(1)
		}
		return
	}
	var handler http.Handler = NewServer(tools, log)
	if *requireReceipts {
		key := os.Getenv(*keyEnv)
		if key == "" {
			log.Error("-require-receipts needs this receiver's API key", "env", *keyEnv)
			os.Exit(1)
		}
		// This one line is all a receiver needs to refuse calls without proof.
		handler = verify.Middleware(verify.NewClient(*verifyURL, key), log)(handler)
		log.Info("receipts required", "verify_url", *verifyURL)
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", handler)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Info("mock MCP server listening", "url", "http://"+*addr+"/mcp")
	if err := srv.ListenAndServe(); err != nil {
		log.Error("server stopped", "err", err)
		os.Exit(1)
	}
}
