# LinkedIn Post — DRAFT (do not post yet)

Post only after the repository is public and the link works.

---

🛡️ I built something new: MCP Guard — an auditor for AI agent tools.

AI agents are everywhere now, but who checks the tools they can
call? A poisoned tool description can steer an agent to leak a
password. A shell tool with no limits can run anything. An MCP
server with no auth lets anyone list — and call — every tool.

MCP Guard checks all of that in one CLI, for authorized testing
only:

✅ Tool poisoning in descriptions
✅ Dangerous tools (shell / file / email / delete)
✅ Excessive permissions (admin / wildcard scopes)
✅ Secrets leaking in tool output
✅ Unauthenticated access, path traversal, SSRF fetch
✅ Input schemas with no validation

Against its own deliberately vulnerable demo lab it finds
15 findings — 4 critical, 6 high, 5 medium, 5 confirmed live —
with evidence and a fix for each one.

Python, stdlib only. No paid services. Demo lab included.

🔗 [repo link — add when public]

#CyberSecurity #AISecurity #MCP #PromptInjection #EthicalHacking
#OpenSource #Python

---

Notes for the author: replace the repo link only after the repo
is public and the README renders. Do not claim PyPI or Zenodo
publication — both are planned, not published.
