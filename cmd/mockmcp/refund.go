package main

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
)

// The refund tool shows how a tool keeps a retry from acting twice.
// ConsequenceOS makes sure one receipt is used once, but a retry after a
// lost reply comes with a new approval and a new receipt. So the tool asks
// for a refund_id, the ID of the refund in the shop's own records, and the
// shop refunds each one once. None of this is in the engine.

const refundToolName = "refund_order"

// refund is one refund, in the currency's smallest unit.
type refund struct {
	order, currency string
	amount          int64
}

// mockShop refunds each refund_id once, as a payment provider does with an
// idempotency key. It forgets everything on restart; a real one must
// remember the IDs for longer than anyone might retry.
type mockShop struct {
	// loseFirstReply makes the shop refund and then not answer, the first
	// time it sees each refund_id.
	loseFirstReply bool

	mu   sync.Mutex
	made map[string]refund // by refund_id
}

var (
	errNoReply  = errors.New("the shop did not answer in time")
	errReusedID = errors.New("this refund_id was used for a different refund")
)

// refund makes the refund, unless one with this ID was made: then again is
// true and nothing moves. total is how many refunds were made so far.
func (s *mockShop) refund(id string, r refund) (again bool, total int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if before, ok := s.made[id]; ok {
		if before != r {
			return false, len(s.made), errReusedID
		}
		return true, len(s.made), nil
	}
	if s.made == nil {
		s.made = map[string]refund{}
	}
	s.made[id] = r
	if s.loseFirstReply {
		return false, len(s.made), errNoReply
	}
	return false, len(s.made), nil
}

func newShop(...refund) *mockShop { return &mockShop{} }

// parseRefunds reads -open-refunds. Stub.
func parseRefunds(string) ([]refund, error) { return nil, nil }

// open records a refund the shop has decided on and returns its ID. Stub.
func (s *mockShop) open(refund) string { return "" }

func (s *mockShop) total() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.made)
}

func refundTool(shop *mockShop) tool {
	text := map[string]any{"type": "string"}
	return tool{
		Name:  refundToolName,
		Title: "Refund an order",
		Description: "Refund an order. Fake: no money moves. refund_id is the refund's ID in the shop's records: " +
			"send the same one when retrying, and never make one up.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"refund_id": text,
				"order_id":  text,
				"amount":    map[string]any{"type": "integer", "exclusiveMinimum": 0, "description": "in the currency's smallest unit, e.g. cents"},
				"currency":  text,
			},
			"required": []string{"refund_id", "order_id", "amount", "currency"},
		},
		Call: func(args map[string]any) (string, bool) { return refundOrder(shop, args) },
	}
}

func refundOrder(shop *mockShop, args map[string]any) (string, bool) {
	refuse := func(why string) (string, bool) {
		return fmt.Sprintf("Refused: %s. Refunds made so far: %d.", why, shop.total()), true
	}
	id, _ := args["refund_id"].(string)
	order, _ := args["order_id"].(string)
	currency, _ := args["currency"].(string)
	amount, _ := args["amount"].(float64) // JSON numbers decode to float64
	switch {
	case strings.TrimSpace(id) == "":
		return refuse("refund_id is required, so a retry can't refund twice")
	case order == "" || currency == "":
		return refuse("order_id and currency are required")
	case amount <= 0 || amount != math.Trunc(amount) || amount > 1<<53:
		return refuse("amount must be a positive whole number")
	}
	again, total, err := shop.refund(id, refund{order: order, currency: currency, amount: int64(amount)})
	switch {
	case errors.Is(err, errNoReply):
		// All the tool can truthfully say: it doesn't know.
		return "The shop did not answer in time, so the refund may or may not have been made.", true
	case err != nil:
		return refuse(err.Error())
	case again:
		return fmt.Sprintf("Refund %s was already made; nothing was refunded again. Refunds made so far: %d.", id, total), false
	}
	return fmt.Sprintf("Refunded %d %s for order %s (refund %s). Refunds made so far: %d.", int64(amount), currency, order, id, total), false
}
