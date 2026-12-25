// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package pubsub

import (
	"fmt"
	"runtime"
	"testing"
	"time"
)

func receive(t *testing.T, ch <-chan *string, n int) map[string]int {
	t.Helper()
	got := map[string]int{}
	timeout := time.After(5 * time.Second)
	for i := 0; i < n; i++ {
		select {
		case msg, ok := <-ch:
			if !ok {
				t.Fatalf("channel closed after %d of %d messages", i, n)
			}
			got[*msg]++
		case <-timeout:
			t.Fatalf("received %d of %d messages", i, n)
		}
	}
	return got
}

func TestPublishReachesEverySubscriber(t *testing.T) {
	l := NewLogger()
	defer l.Close()

	a, b := l.Subscribe(), l.Subscribe()
	l.Publish("one")
	if _, err := l.Write([]byte("two")); err != nil {
		t.Fatal(err)
	}
	for name, ch := range map[string]<-chan *string{"a": a, "b": b} {
		if got := receive(t, ch, 2); got["one"] != 1 || got["two"] != 1 {
			t.Errorf("subscriber %s received %v", name, got)
		}
	}
}

// A message published before anyone subscribes is dropped.
func TestPublishWithoutSubscribers(t *testing.T) {
	l := NewLogger()
	defer l.Close()

	l.Publish("lost")
	ch := l.Subscribe()
	l.Publish("kept")
	if got := receive(t, ch, 1); got["kept"] != 1 {
		t.Errorf("received %v, want only the message published after subscribing", got)
	}
}

// A subscriber that falls behind its buffer still receives every message.
func TestSlowSubscriber(t *testing.T) {
	l := NewLogger()
	defer l.Close()

	ch := l.Subscribe()
	const n = 250
	for i := 0; i < n; i++ {
		l.Publish(fmt.Sprintf("msg %d", i))
	}
	if got := receive(t, ch, n); len(got) != n {
		t.Errorf("received %d distinct messages, want %d", len(got), n)
	}
}

func TestCloseClosesSubscriptions(t *testing.T) {
	l := NewLogger()
	ch := l.Subscribe()
	l.Close()

	select {
	case _, ok := <-ch:
		if ok {
			// a message may still be buffered; the channel must close after it
			for range ch {
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the subscription was not closed")
	}
}

// Publishing while subscribers come and go is safe (run with -race).
func TestConcurrentSubscribeAndPublish(t *testing.T) {
	l := NewLogger()
	defer l.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			l.Publish("tick")
		}
	}()
	for i := 0; i < 10; i++ {
		_ = l.Subscribe()
	}
	<-done
}

// Closing while the broadcaster still holds messages sends none of them on
// a closed subscription: a message taken from the queue before the close
// finds no subscriber left.
func TestCloseWhileMessagesWait(t *testing.T) {
	for i := 0; i < 300; i++ {
		l := NewLogger()
		_ = l.Subscribe()
		for j := 0; j < 20; j++ {
			l.Publish("tick")
		}
		l.Close()
	}
}

// A subscriber that leaves ends the sends waiting for it, and the others
// still receive every message.
func TestUnsubscribe(t *testing.T) {
	l := NewLogger()
	defer l.Close()

	const n = 250
	gone, stays := l.Subscribe(), l.Subscribe()
	before := runtime.NumGoroutine()
	for i := 0; i < n; i++ {
		l.Publish(fmt.Sprintf("msg %d", i))
	}
	if got := receive(t, stays, n); len(got) != n {
		t.Fatalf("received %d distinct messages, want %d", len(got), n)
	}

	l.Unsubscribe(gone)
	l.Unsubscribe(gone) // no longer subscribed
	for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before; {
		if time.Now().After(deadline) {
			t.Fatalf("%d sends still wait for a subscriber that left", runtime.NumGoroutine()-before)
		}
		time.Sleep(10 * time.Millisecond)
	}

	l.Publish("later")
	if got := receive(t, stays, 1); got["later"] != 1 {
		t.Errorf("received %v after the other subscriber left", got)
	}
	if len(gone) != cap(gone) {
		t.Errorf("a subscriber that left holds %d messages, want the %d it had", len(gone), cap(gone))
	}
}
