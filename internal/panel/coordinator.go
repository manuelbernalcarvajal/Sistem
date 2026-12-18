package panel

import (
	"context"
	"sync"
	"time"
	_ "time/tzdata"

	"github.com/manuelbernalcarvajal/Sistem/internal/protocol"
)

const (
	DefaultCoordEvalDelay = 10 * time.Second
	SlotSpacing           = 30 * time.Minute
)

// Coordinator assigns nighttime update slots 30 minutes apart within 02:00-04:30.
// When more than 5 nodes exist, it balances them evenly (2-by-2, 3-by-3, etc.)
// across the least-loaded slots.
type Coordinator struct {
	mu        sync.Mutex
	slots     map[string]time.Time
	evalDelay time.Duration
}

func NewCoordinator(evalDelay time.Duration) *Coordinator {
	if evalDelay <= 0 {
		evalDelay = DefaultCoordEvalDelay
	}
	return &Coordinator{
		slots:     make(map[string]time.Time),
		evalDelay: evalDelay,
	}
}

// Evaluate waits for the 10s race-avoidance window, then evaluates or assigns
// a 30-minute spaced slot within 02:00-04:30 local time.
func (c *Coordinator) Evaluate(ctx context.Context, keyID string, proposedAt time.Time, tzName string) protocol.ScheduleResponse {
	timer := time.NewTimer(c.evalDelay)
	select {
	case <-ctx.Done():
		timer.Stop()
		return protocol.ScheduleResponse{
			Approved:   true,
			AssignedAt: proposedAt,
			Reason:     "cancelled; using proposed time",
		}
	case <-timer.C:
	}

	loc := time.UTC
	if tzName != "" {
		if l, err := time.LoadLocation(tzName); err == nil {
			loc = l
		}
	}

	localProp := proposedAt.In(loc)
	dayBase := time.Date(localProp.Year(), localProp.Month(), localProp.Day(), 2, 0, 0, 0, loc)

	// 5 standard 30-minute slots: 02:00, 02:30, 03:00, 03:30, 04:00
	candidates := make([]time.Time, 5)
	for i := 0; i < 5; i++ {
		candidates[i] = dayBase.Add(time.Duration(i) * SlotSpacing)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// Prune stale slots in the past (> 24h old)
	cutoff := time.Now().Add(-24 * time.Hour)
	for k, t := range c.slots {
		if t.Before(cutoff) {
			delete(c.slots, k)
		}
	}

	// Count how many OTHER nodes are assigned to each slot
	counts := make([]int, len(candidates))
	for otherKey, otherTime := range c.slots {
		if otherKey == keyID {
			continue
		}
		for i, cand := range candidates {
			diff := otherTime.Sub(cand)
			if diff < 0 {
				diff = -diff
			}
			if diff < 15*time.Minute {
				counts[i]++
				break
			}
		}
	}

	minLoad := counts[0]
	for _, cnt := range counts[1:] {
		if cnt < minLoad {
			minLoad = cnt
		}
	}

	// Find which candidate slot is closest to proposedAt
	closestIdx := 0
	bestDiff := absDuration(localProp.Sub(candidates[0]))
	for i := 1; i < len(candidates); i++ {
		if d := absDuration(localProp.Sub(candidates[i])); d < bestDiff {
			bestDiff = d
			closestIdx = i
		}
	}

	if counts[closestIdx] == minLoad && bestDiff <= 15*time.Minute {
		assigned := candidates[closestIdx]
		c.slots[keyID] = assigned
		return protocol.ScheduleResponse{
			Approved:   true,
			AssignedAt: assigned,
			Reason:     "slot approved",
		}
	}

	// Pick the least-loaded slot
	chosenIdx := 0
	for i := range candidates {
		if counts[i] == minLoad {
			chosenIdx = i
			break
		}
	}
	assigned := candidates[chosenIdx]
	c.slots[keyID] = assigned
	return protocol.ScheduleResponse{
		Approved:   false,
		AssignedAt: assigned,
		Reason:     "rebalanced to least-loaded 30m slot",
	}
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}
