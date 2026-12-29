// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package pubsub

import (
	"slices"
	"sync"

	"github.com/caffix/queue"
)

// Logger provides functionality for logging and subscribing to logs.
type Logger struct {
	sync.Mutex
	done       chan struct{} // Channel to signal closure of the logger.
	q          queue.Queue   // Embeds a queue for managing log messages.
	subscribed []*subscriber // Those the log messages are sent to.
}

// subscriber is one receiver of the log messages.
type subscriber struct {
	ch   chan *string
	left chan struct{} // closed when the subscriber leaves (Unsubscribe)
}

// NewLogger initializes and returns a new instance of Logger.
func NewLogger() *Logger {
	l := &Logger{
		done: make(chan struct{}),
		q:    queue.NewQueue(),
	}
	// unguarded: the engine cannot run without this loop; a panic in it
	// stops the engine, where it is seen and the engine is started again
	go l.broadcastMessages()
	return l
}

// Publish sends a log message to the logger.
func (l *Logger) Publish(msg string) {
	l.Lock()
	n := len(l.subscribed)
	l.Unlock()

	if n > 0 {
		l.q.Append(msg)
	}
}

// Write allows the Logger to be used as a Writer and in structured logging.
func (l *Logger) Write(p []byte) (n int, err error) {
	l.Publish(string(p))
	return len(p), nil
}

// Subscribe provides a read-only channel to receive log messages.
// This allows external components to "listen" for new logs. A receiver that
// stops reading before the logger closes must leave with Unsubscribe.
func (l *Logger) Subscribe() <-chan *string {
	l.Lock()
	defer l.Unlock()

	s := &subscriber{ch: make(chan *string, 100), left: make(chan struct{})}
	l.subscribed = append(l.subscribed, s)
	return s.ch
}

// Unsubscribe ends the delivery of messages to a channel Subscribe returned,
// and the sends waiting for room in it. The channel is not closed. A channel
// that is not subscribed, or no longer, is ignored.
func (l *Logger) Unsubscribe(ch <-chan *string) {
	l.Lock()
	defer l.Unlock()

	i := slices.IndexFunc(l.subscribed, func(s *subscriber) bool { return s.ch == ch })
	if i < 0 {
		return
	}
	close(l.subscribed[i].left)
	l.subscribed = slices.Delete(l.subscribed, i, i+1)
}

func (l *Logger) Close() {
	close(l.done)
	// drain the queue
	l.q.Process(func(any) {})

	l.Lock()
	defer l.Unlock()

	// Close all subscribed channels to signal that no more messages will be sent.
	for _, s := range l.subscribed {
		close(s.ch)
	}
	// a message the broadcaster had already taken from the queue finds no
	// subscriber left, and is not sent on a closed channel
	l.subscribed = nil
}

func (l *Logger) broadcastMessages() {
	for {
		select {
		case <-l.done:
			return
		case <-l.q.Signal():
		}

		l.q.Process(l.msgToSubscribers)
	}
}

func (l *Logger) msgToSubscribers(e any) {
	msg, ok := e.(string)
	if !ok {
		return
	}

	l.Lock()
	defer l.Unlock()

	for _, s := range l.subscribed {
		select {
		case <-l.done:
			return
		case s.ch <- &msg:
		default:
			// unguarded: send recovers from the one panic it can meet, a subscriber
			// that left
			go l.send(s, msg)
		}
	}
}

// send delivers a message to a subscriber whose buffer was full. Close can
// close the channel while the send waits, so that panic is recovered: the
// message is dropped with the logger. A subscriber that leaves ends the wait.
func (l *Logger) send(s *subscriber, msg string) {
	defer func() { _ = recover() }()

	select {
	case <-l.done:
	case <-s.left:
	case s.ch <- &msg:
	}
}
