package intelligence

import (
	"errors"
	"sync"
	"time"
)

// ErrCircuitOpen is returned when a circuit breaker is open
var ErrCircuitOpen = errors.New("circuit breaker is open")

// CircuitBreaker implements a circuit breaker pattern for API calls
type CircuitBreaker struct {
	mu               sync.RWMutex
	failureThreshold uint32
	resetTimeout     time.Duration
	state            CircuitState
	failureCount     uint32
	lastFailureTime  time.Time
}

// NewCircuitBreaker creates a new circuit breaker with the given failure threshold and reset timeout
func NewCircuitBreaker(failureThreshold uint32, resetTimeout time.Duration) *CircuitBreaker {
	return &CircuitBreaker{
		failureThreshold: failureThreshold,
		resetTimeout:     resetTimeout,
		state:            CircuitClosed,
		failureCount:     0,
	}
}

// State returns the current state of the circuit breaker
func (cb *CircuitBreaker) State() CircuitState {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	// Check if we should transition from open to half-open
	if cb.state == CircuitOpen && time.Since(cb.lastFailureTime) >= cb.resetTimeout {
		cb.state = CircuitHalfOpen
	}

	return cb.state
}

// Execute runs the provided function if the circuit breaker allows it
func (cb *CircuitBreaker) Execute(fn func() error) error {
	cb.mu.Lock()

	// Check if circuit is open
	if cb.state == CircuitOpen {
		// Check if we should transition to half-open
		if time.Since(cb.lastFailureTime) >= cb.resetTimeout {
			cb.state = CircuitHalfOpen
		} else {
			cb.mu.Unlock()
			return ErrCircuitOpen
		}
	}

	cb.mu.Unlock()

	// Execute the function
	err := fn()

	cb.mu.Lock()
	defer cb.mu.Unlock()

	if err != nil {
		// Record failure
		cb.failureCount++
		cb.lastFailureTime = time.Now()

		// Open circuit if threshold exceeded
		if cb.failureCount >= cb.failureThreshold {
			cb.state = CircuitOpen
		}

		return err
	}

	// Success: reset failure counter and close circuit
	cb.failureCount = 0
	cb.state = CircuitClosed

	return nil
}

// Reset resets the circuit breaker to its initial closed state
func (cb *CircuitBreaker) Reset() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.state = CircuitClosed
	cb.failureCount = 0
}
