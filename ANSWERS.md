# Problem 3: what the code does

The code builds a small **worker pool**. Four goroutines wait for work on a channel. The work is not data but
functions: whoever wants something done puts a function into the channel, and a free worker runs it. `main` puts in one
function that prints `HERE1`, prints `Hello` itself, and ends.

## How the constructs work

| Construct | What it does |
|---|---|
| `make(chan func(), 10)` | Makes a channel that carries functions without arguments or results, with room for 10 of them. |
| `go func() { ... }()` | Starts an unnamed function in a new goroutine. `main` does not wait for it. |
| `for f := range cnp` | Takes the next function from the channel. Waits while the channel is empty, and ends only when the channel is closed **and** empty. |
| `f()` | Runs the function that was received, inside the worker's goroutine. |
| `cnp <- func() { ... }` | Sends a function into the channel. It is only stored, not run, at this point. |

## Where this is useful

- Limiting how much runs at once: at most 4 API calls, database queries or file operations at a time.
- Background work a request should not wait for: sending mail, writing logs, resizing pictures.
- Handling events: a reader puts each event into the queue and goes on reading while workers handle them. In a security
  agent this can be events from an eBPF ring buffer.
- With `func()` as the type, one pool can run any kind of task. The closure carries the values it needs.

## Why the loop runs 4 times

Each round starts one worker, so there are 4 workers, and at most 4 functions run at the same time. A fifth one waits in
the channel until a worker is free. The number is not tied to the CPU count: for work that mostly waits (network, disk) more workers
make sense, for pure computing about as many as there are CPUs.

## What the 10 in `make(chan func(), 10)` means

It is the size of the buffer. Up to 10 functions can wait in the channel, so a send returns at once even if no worker is
ready. When 10 are waiting, the next send blocks until a worker takes one. That slows the sender down instead of
letting the queue grow without limit. With no buffer, each send would wait until a worker receives.

## Why `HERE1` is not printed

When `main` returns, the whole program ends, and goroutines that are still running or waiting are simply cut off.

1. The send does not wait, because the buffer has room.
2. `main` goes straight on, prints `Hello` and returns.
3. The worker that should run the function usually has not been scheduled yet, so it never gets to print.

It is a race, not a rule: now and then a worker is fast enough. `snippet/count.sh` counts it on my machine:

```
original: HERE1 printed in 189 of 2000 runs
fixed: HERE1 printed in 2000 of 2000 runs
```

**The fix** (`snippet/fixed/main.go`): `main` closes the channel when there is no more work, so the workers' loops end, and
waits for them with a `sync.WaitGroup`. `time.Sleep` would hide the problem, not solve it. The channel is never closed in the
original, so its workers would wait forever if `main` stayed alive: a goroutine leak.
