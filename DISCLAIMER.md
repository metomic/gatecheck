# Disclaimer

Gatecheck for MCP ("Gatecheck") is a free, open-source **decision-support tool**. Please read this before relying on its output.

- **Not a guarantee.** A Gatecheck decision record reflects the evidence that was available and checked at the time of the assessment. A PASS does not mean an MCP server is secure, and no automated or AI-assisted review can find every vulnerability, malicious behaviour or misconfiguration. MCP servers, their dependencies and their operators can change after an assessment.
- **AI output can be wrong.** Gatecheck is run by an AI agent. The agent can misread evidence, miss issues, or report issues that are not real. Qualified people in your organisation should review the findings and make the final decision.
- **Heuristics, not proof.** The helper scripts use pattern matching and public data sources (package registries, OSV.dev, GitHub, OpenSSF Scorecard, the MCP Registry). Those sources can be incomplete, delayed or unavailable.
- **Ratings can vary.** Gate statuses and criterion ratings are assigned by an AI assistant following the rubric, so the same server can be rated differently on another run or by another model. Only the arithmetic from ratings to verdict is fixed.
- **No detection rate is claimed.** Gatecheck claims no detection accuracy or false-negative rate for its checks. A check that finds nothing is not evidence that nothing is there.
- **Not a penetration test.** Gatecheck never calls the server's tools, so it does not observe what they do when they run.
- **The server under review can try to manipulate the assessment.** Tool descriptions, documentation and other content from the server can carry instructions aimed at the assessing AI. Gatecheck tells the AI to treat them as evidence, but that cannot be guaranteed.
- **PASS is not a certification.** A PASS means no blocking finding was found in the evidence checked. It is not a certification or an endorsement of the server or its publisher.
- **Documents you supply.** If you give Gatecheck documents that aren't public (for example a DPA, an audit report or a vendor's answers), it checks only that they appear relevant: the vendor named, the product covered, the date and the scope. It does not and cannot verify that they are genuine, complete or still in force. You are responsible for the documents you supply and for any decision that relies on them; records list every supplied document so reviewers can check them.
- **Run it safely.** Follow the safety guidance in the skill: don't install or start untrusted MCP servers outside an isolated sandbox, and don't use production credentials when inspecting a server.
- **Not professional advice.** Gatecheck does not provide legal, regulatory, compliance or audit advice, and using it does not by itself demonstrate compliance with any framework or regulation.
- **No warranty; limitation of liability.** Gatecheck is provided "AS IS", without warranties or conditions of any kind, as set out in Sections 7 and 8 of the [Apache License 2.0](LICENSE). To the maximum extent permitted by applicable law, Metomic and the contributors accept no liability for any loss or damage, direct or indirect, arising from the use of, or reliance on, Gatecheck or its output. Nothing in this disclaimer excludes or limits liability that cannot be excluded or limited under applicable law.

By using Gatecheck you accept these terms and the terms of the Apache License 2.0.
