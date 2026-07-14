# Use a purpose-built in-memory graph engine

The analyzer will build indexed authorization and capability graphs in memory, materialize proofs lazily, and persist only encrypted snapshots, assessment results, and workspace state. An external graph database was rejected because it would add a separately operated service and complicate artifact protection; spill-to-disk or another storage engine will be introduced only if benchmarks show the agreed environment scale cannot be met on a practical workstation.
