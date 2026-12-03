# Security Policy

## Authorized testing only

MCP Guard is an auditor for MCP servers you own or have explicit
written permission to test. It refuses to run without `--authorized`
plus `--scope-file`, or `--i-own-this-lab` for the local demo lab.
It never scans private IPs or the cloud-metadata IP
`169.254.169.254`.

## The demo lab is vulnerable by design

`lab/` is a deliberately vulnerable MCP-like server with fake data.
Run it only on `127.0.0.1`, only while testing, and never deploy
or expose it.

## Reporting a vulnerability

If you find a security problem in MCP Guard itself, open an issue
on the repository or contact the author. Do not use the tool to
test a target you do not own.
