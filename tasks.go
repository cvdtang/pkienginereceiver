package pkienginereceiver

import (
	"context"
	"sync"
)

// Runs in a worker and returns the step that handles its result.
type task func() step

// Runs on the goroutine that called runTasks, so steps can share state without locks.
// Returns the tasks that follow from the result.
type step func() []task

// Runs the tasks and those that follow from them with at most limit at a time,
// until all are done or ctx ended. The newest task goes first, so started work is finished before new work.
func runTasks(ctx context.Context, limit int, queue []task) {
	tasks, steps := make(chan task), make(chan step)
	var wg sync.WaitGroup
	for range limit {
		wg.Go(func() {
			for run := range tasks {
				steps <- run()
			}
		})
	}
	defer wg.Wait()
	defer close(tasks)

	running := 0
	for {
		if ctx.Err() != nil {
			queue = nil
		}
		// Sending to a nil channel blocks, which leaves only the receive.
		var free chan task
		var newest task
		if len(queue) > 0 {
			free, newest = tasks, queue[len(queue)-1]
		} else if running == 0 {
			return
		}
		select {
		case free <- newest:
			queue = queue[:len(queue)-1]
			running++
		case handle := <-steps:
			running--
			if handle != nil {
				queue = append(queue, handle()...)
			}
		}
	}
}
