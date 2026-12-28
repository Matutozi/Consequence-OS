package main

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// The refund tool shows how a tool keeps a retry from acting twice.
// ConsequenceOS makes sure one receipt is used once, but a retry after a
// lost reply comes with a new approval and a new receipt. So the shop
// decides on each refund first and gives it an ID in its own records,
// before any agent acts. The tool makes only refunds in those records, each
// once. An agent that starts over and has lost the ID looks it up with
// refunds.list; one it makes up is refused. None of this is in the engine.

const refundListToolName = "refunds.list"

const refundToolName = "refund_order"

// refund is one refund, in the currency's smallest unit.
type refund struct {
	order, currency string
	amount          int64
}

// record is a refund the shop has decided on.
type record struct {
	refund
	id   string
	made bool
}

// mockShop makes each refund in its records once, as a payment provider
// does with an idempotency key. It forgets everything on restart; a real
// one must remember for longer than anyone might retry.
type mockShop struct {
	// loseFirstReply makes the shop refund and then not answer, the first
	// time it makes each refund.
	loseFirstReply bool

	mu      sync.Mutex
	records []*record // oldest first
}

var (
	errNoReply   = errors.New("the shop did not answer in time")
	errUnknownID = errors.New("this refund_id isn't in the shop's records; find the right one with " + refundListToolName + ", and never make one up")
	errOtherID   = errors.New("this refund_id is for a different refund: the order, amount and currency must be the ones in the shop's records")
)

// newShop returns a shop that has decided on these refunds.
func newShop(refunds ...refund) *mockShop {
	s := &mockShop{}
	for _, r := range refunds {
		s.open(r)
	}
	return s
}

// open records a refund the shop has decided on, and returns its ID. Only
// the shop does this: no tool offers it to agents. Two refunds for one
// order are two records. The ID is no secret, since a call must also match
// the record's order, amount and currency.
func (s *mockShop) open(r refund) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 1
	for _, rec := range s.records {
		if rec.order == r.order {
			n++
		}
	}
	id := fmt.Sprintf("rf-%s-%d", r.order, n)
	s.records = append(s.records, &record{refund: r, id: id})
	return id
}

// refund makes the refund recorded under id, unless it was made: then again
// is true and nothing moves. total is how many refunds were made so far.
func (s *mockShop) refund(id string, r refund) (again bool, total int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.IndexFunc(s.records, func(rec *record) bool { return rec.id == id })
	switch {
	case i < 0:
		return false, s.count(), errUnknownID
	case s.records[i].refund != r:
		return false, s.count(), errOtherID
	case s.records[i].made:
		return true, s.count(), nil
	}
	s.records[i].made = true
	if s.loseFirstReply {
		return false, s.count(), errNoReply
	}
	return false, s.count(), nil
}

// forOrder returns copies of the shop's records for an order.
func (s *mockShop) forOrder(order string) []record {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []record
	for _, rec := range s.records {
		if rec.order == order {
			out = append(out, *rec)
		}
	}
	return out
}

func (s *mockShop) count() (made int) { // s.mu is held
	for _, rec := range s.records {
		if rec.made {
			made++
		}
	}
	return made
}

func (s *mockShop) total() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count()
}

// parseRefunds reads -open-refunds: ORDER:AMOUNT:CURRENCY, comma-separated,
// with the amount in the currency's smallest unit.
func parseRefunds(list string) ([]refund, error) {
	if strings.TrimSpace(list) == "" {
		return nil, nil
	}
	var out []refund
	for _, item := range strings.Split(list, ",") {
		parts := strings.Split(strings.TrimSpace(item), ":")
		if len(parts) != 3 || parts[0] == "" || parts[2] == "" {
			return nil, fmt.Errorf("%q must be ORDER:AMOUNT:CURRENCY, such as 1042:8400:USD", item)
		}
		amount, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || amount <= 0 {
			return nil, fmt.Errorf("%q: the amount must be a positive whole number", item)
		}
		out = append(out, refund{order: parts[0], amount: amount, currency: parts[2]})
	}
	return out, nil
}

func refundTool(shop *mockShop) tool {
	text := map[string]any{"type": "string"}
	return tool{
		Name:  refundToolName,
		Title: "Refund an order",
		Description: "Refund an order. Fake: no money moves. refund_id is the refund's ID in the shop's records, which " +
			refundListToolName + " finds: send the same one when retrying, and never make one up.",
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

func refundListTool(shop *mockShop) tool {
	return tool{
		Name:  refundListToolName,
		Title: "List an order's refunds",
		Description: "List the refunds in the shop's records for an order, with each one's refund_id and whether it was made. " +
			"It changes nothing.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"order_id": map[string]any{"type": "string"}},
			"required":   []string{"order_id"},
		},
		Call: func(args map[string]any) (string, bool) {
			order, _ := args["order_id"].(string)
			if order == "" {
				return "order_id is required.", true
			}
			records := shop.forOrder(order)
			if len(records) == 0 {
				return fmt.Sprintf("The shop has no refund for order %s.", order), false
			}
			var b strings.Builder
			fmt.Fprintf(&b, "Refunds for order %s:", order)
			for _, r := range records {
				state := "not made yet"
				if r.made {
					state = "already made"
				}
				fmt.Fprintf(&b, "\n- %s: %d %s, %s", r.id, r.amount, r.currency, state)
			}
			return b.String(), false
		},
	}
}
