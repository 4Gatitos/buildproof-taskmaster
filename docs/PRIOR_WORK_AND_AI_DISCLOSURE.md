# Prior work and AI assistance disclosure

**Status:** draft; not ready for submission until every `PENDING_JAN` item is resolved.
**Evidence cut:** 2026-08-31.

This document separates runtime AI from development assistance and avoids claiming originality, sole human authorship or a verified start date that has not been established from repository history.

## Runtime AI

- The code contains a `GenAIPlanner` path targeting `gemini-3.5-flash` through the Google GenAI SDK (`google-genai`).
- Gemini's intended role is limited to proposing a structured dependency DAG from a bounded checklist and planner-visible file inventory.
- Deterministic policy validates the plan; deterministic evidence rules produce the verdict.
- Local contract tests and the integrated schema seam use simulated or injected components. Two one-call v17 attempts did receive real Gemini responses through the Google GenAI SDK, but deterministic policy rejected both with `PolicyError`; neither produced a validated or executed plan and neither is a `PASS`. A qualifying response-to-plan-to-execution record remains `PENDING_LIVE_EVIDENCE`.
- Offline deterministic planning is a test control and must not be described as Gemini evidence.

## Development-time AI assistance

- OpenAI Codex has been used as an AI-assisted development environment for research synthesis, drafting, scaffolding, code/test iteration, review and documentation.
- AI-generated or AI-edited output has deterministic tests where available and remains subject to `PENDING_JAN` final review; neither condition makes every output correct or human-authored.
- `PENDING_JAN`: confirm whether any other coding assistant, model, IDE agent, text generator, image generator or synthetic voice was used, and add its role.
- `PENDING_JAN`: record the entrant's substantive creative decisions in the final authorship log, including problem selection, scope, workflow semantics, fixture design, claim boundaries and final narrative.

## Prior work inventory

| Item | Current fact | Required disclosure action |
| --- | --- | --- |
| BuildProof concept/name | Earliest dated design artifacts in this workspace are from 2026-08-10, inside the Submission Period | Preserve 2026-08-10 as the project start date unless Jan identifies earlier work |
| BuildProof implementation | The executable repository begins with commit `2bb8f9df2dda7b98655e3981fcf4ca304ccb4701` on 2026-08-26 | Disclose that design work preceded the executable repository; no pre-2026-08-03 BuildProof artifact has been observed |
| GrantFlow | Separate candidate was killed and is not part of the selected build | `PENDING_JAN`: confirm no GrantFlow or other project code/data was copied into BuildProof |
| Synthetic fixtures | Six project-owned fixture directories are present and declared to have zero external actions: five release-safety cases and held-out F06 | `PENDING_JAN`: confirm authorship and licensing of every fixture file |
| Standard tools and libraries | Python standard library, Google GenAI SDK, Google Cloud Firestore client, FastAPI, Uvicorn, Hatchling and test tooling are declared | Preserve package names, versions/lock evidence and licenses in the final repo |
| Boilerplate, templates or snippets | No complete provenance audit is recorded in this document | `PENDING_JAN`: list any copied starter, template, snippet or generated asset and its license |
| External datasets or user data | None are used by the observed fixture suite | Do not add data-source claims unless this remains true after freeze |

## Licensing and ownership boundary

- The repository currently contains an MIT `LICENSE` for the new BuildProof source and synthetic fixtures unless a file states otherwise.
- Open-source dependencies remain governed by their own licenses; the MIT file does not relicense them.
- The hackathon rules state that the entrant retains project IP while granting Google and related parties a broad perpetual, non-exclusive promotional/evaluation license upon submission.
- `PENDING_JAN`: confirm the entrant owns or is authorized to submit every source file, fixture, image, font, recording and third-party asset.
- No patent search or proof of novelty has been performed. Do not describe BuildProof as patented, patent-pending, unique in the market or the first of its kind.

## Paste-ready disclosure draft

> BuildProof was developed for the All Things Agentic Hackathon using Python and standard open-source dependencies. OpenAI Codex assisted with research synthesis, scaffolding, code and test iteration, review, and documentation. The runtime agent path is designed to use Gemini 3.5 Flash through the Google GenAI SDK to propose a bounded task graph; deterministic policy controls execution and verdicts. This runtime sentence may be changed to present tense only after the matching live evidence is captured. The repository includes project-owned synthetic fixtures and discloses its dependencies and license. Any pre-existing template, snippet, or asset incorporated into the final frozen commit is listed below.

The paragraph above must not be submitted until these fields are completed:

- `project start date:` 2026-08-10 (earliest dated BuildProof design artifacts; executable repository began 2026-08-26)
- `PENDING_JAN — substantive human decisions:` [enter concise list]
- `PENDING_JAN — other AI tools:` [none, or list tool and role]
- `PENDING_JAN — prior code/templates/assets:` [none, or list origin/license]
- `PENDING_JAN — ownership confirmation:` [confirmed / unresolved]
- `PENDING_LIVE_EVIDENCE — runtime Gemini evidence:` [model, response/run ID, timestamp, artifact hash]

## References

- [Architecture](ARCHITECTURE.md)
- [Threat model](THREAT_MODEL.md)
- [Authorship and decisions](AUTHORSHIP_AND_DECISIONS.md)
- [MIT license](../LICENSE)
- [Official rules summary](OFFICIAL_RULES_SUMMARY.md)
- [Official Rules](https://allthingsagentichackathon.devpost.com/rules)
