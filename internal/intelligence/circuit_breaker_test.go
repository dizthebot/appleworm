package intelligence

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestCircuitBreaker_OpenClose(t *testing.T) {
	breaker := NewCircuitBreaker(3, 5*time.Second)

	// Test initial closed state
	assert.Equal(t, CircuitClosed, breaker.State())

	// Simulate failures to open circuit
	for i := 0; i < 3; i++ {
		err := breaker.Execute(func() error {
			return errors.New("failure")
		})
		assert.Error(t, err)
	}

	// Circuit should now be open
	assert.Equal(t, CircuitOpen, breaker.State())

	// Calls should fail fast
	err := breaker.Execute(func() error {
		return nil // This shouldn't run
	})
	assert.ErrorIs(t, err, ErrCircuitOpen)
}

func TestCircuitBreaker_HalfOpenTransition(t *testing.T) {
	breaker := NewCircuitBreaker(2, 100*time.Millisecond)

	// Open the circuit
	for i := 0; i < 2; i++ {
		breaker.Execute(func() error {
			return errors.New("failure")
		})
	}

	assert.Equal(t, CircuitOpen, breaker.State())

	// Wait for reset timeout
	time.Sleep(150 * time.Millisecond)

	// Should transition to half-open
	assert.Equal(t, CircuitHalfOpen, breaker.State())

	// Successful call should close the circuit
	err := breaker.Execute(func() error {
		return nil
	})
	assert.NoError(t, err)
	assert.Equal(t, CircuitClosed, breaker.State())
}

func TestCircuitBreaker_HalfOpenFailure(t *testing.T) {
	breaker := NewCircuitBreaker(2, 100*time.Millisecond)

	// Open the circuit
	for i := 0; i < 2; i++ {
		breaker.Execute(func() error {
			return errors.New("failure")
		})
	}

	// Wait for reset timeout
	time.Sleep(150 * time.Millisecond)

	// Fail in half-open state
	err := breaker.Execute(func() error {
		return errors.New("failure")
	})
	assert.Error(t, err)

	// Should reopen the circuit
	assert.Equal(t, CircuitOpen, breaker.State())
}

func TestCircuitBreaker_SuccessResetsCounter(t *testing.T) {
	breaker := NewCircuitBreaker(3, 5*time.Second)

	// Record one failure
	breaker.Execute(func() error {
		return errors.New("failure")
	})

	// Succeed once
	breaker.Execute(func() error {
		return nil
	})

	// Failure counter should reset
	assert.Equal(t, CircuitClosed, breaker.State())

	// Need another failure to trigger circuit
	for i := 0; i < 3; i++ {
		breaker.Execute(func() error {
			return errors.New("failure")
		})
	}

	assert.Equal(t, CircuitOpen, breaker.State())
}

func TestCircuitBreaker_ConcurrentAccess(t *testing.T) {
	breaker := NewCircuitBreaker(10, 5*time.Second)

	// Launch concurrent goroutines
	done := make(chan error, 20)

	for i := 0; i < 20; i++ {
		go func(iteration int) {
			if iteration%2 == 0 {
				done <- breaker.Execute(func() error {
					return errors.New("failure")
				})
			} else {
				done <- breaker.Execute(func() error {
					return nil
				})
			}
		}(i)
	}

	// Collect results
	for i := 0; i < 20; i++ {
		<-done
	}

	// Should be thread-safe and reach some state
	state := breaker.State()
	assert.True(t, state == CircuitClosed || state == CircuitOpen || state == CircuitHalfOpen)
}

func TestCircuitBreaker_FailureThreshold(t *testing.T) {
	breaker := NewCircuitBreaker(5, 5*time.Second)

	// Failures below threshold should stay closed
	for i := 0; i < 4; i++ {
		breaker.Execute(func() error {
			return errors.New("failure")
		})
	}

	assert.Equal(t, CircuitClosed, breaker.State())

	// Fifth failure should open
	breaker.Execute(func() error {
		return errors.New("failure")
	})

	assert.Equal(t, CircuitOpen, breaker.State())
}
