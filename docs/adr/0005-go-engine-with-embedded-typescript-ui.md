---
status: superseded by ADR-0007
---

# Use a Go engine with an embedded TypeScript UI

Collection, authorization evaluation, graph search, artifact handling, the CLI, and the loopback server will be implemented in Go, with a TypeScript and React graph UI embedded into the compiled binary. An all-TypeScript implementation was rejected because predictable standalone distribution and memory-efficient analysis at the target scale matter more than using one language; putting analysis logic in the UI was rejected so presentation cannot alter security conclusions.
