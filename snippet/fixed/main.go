// The same worker pool, but main waits until the work is done.
package main

import (
	"fmt"
	"sync"
)

func main() {
	cnp := make(chan func(), 10)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range cnp {
				f()
			}
		}()
	}
	cnp <- func() {
		fmt.Println("HERE1")
	}
	close(cnp) // no more work: each worker's range loop ends once the channel is empty
	wg.Wait()  // main stays until all four workers have returned
	fmt.Println("Hello")
}
