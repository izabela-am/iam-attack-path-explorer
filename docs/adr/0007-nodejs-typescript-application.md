---
status: accepted
---

# Build the application with Node.js and TypeScript

The collector, analyzer, CLI, loopback server, and React UI will be built with Node.js and TypeScript, with all security conclusions produced outside the presentation layer. A workspace will separate snapshot schema, collection, authorization, techniques, graph analysis, assessment lifecycle, CLI, and UI packages; only the collector may depend on AWS SDK clients that query live environments. This supersedes ADR-0005's Go engine based on the project's Node.js constraint; the analyzer will retain purpose-built indexes and lazy proof materialization, and the agreed scale targets will be enforced with benchmarks rather than assumed from the runtime choice.
