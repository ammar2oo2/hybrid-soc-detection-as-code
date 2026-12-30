# 0009: A local KQL engine for the cloud detections

**Context:** REQ-05 wants KQL queries tested locally, without a cloud account. Microsoft's own emulator is a container, and this project uses no container software.

| Option | Finding |
| --- | --- |
| Microsoft's Kusto emulator | Needs containers. Closest to the real thing |
| [KustoLoco](https://github.com/NeilMacMullen/kusto-loco) 1.5.2 | Free (MIT), 9 MB, runs on .NET from Python. Built on Microsoft's KQL parser, which checks every query against the table columns |
| An own evaluator | Proves only that our copy agrees with itself |

**Choice:** KustoLoco, with 14 packages pinned by checksum. On 2026-12-25 the owner approved the downloads and accepted Microsoft's licence for the parser. The packages are never put into the repository.

**Consequences:** it is not Microsoft's engine. One gap was found: comparing with a named list silently answers "no", so lists are written out and the test refuses the other form. Times that end in Z are shifted, so test times carry no zone. The test data goes in as KQL text, so the same test can be pasted into another KQL engine. The first run in a real workspace may still show differences.
