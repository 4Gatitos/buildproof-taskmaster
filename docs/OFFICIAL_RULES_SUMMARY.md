# All Things Agentic Hackathon — official rules summary

**Verified:** 2026-08-27
**Source hierarchy:** Official Rules control; overview, FAQ, resources, schedule
and updates are operational guidance.
**Action boundary:** public read-only review; no account creation, terms
acceptance, billing activation or submission is claimed here.

## Submission window and deadline

- The Official Rules set the Submission Period from 2026-08-03 09:00 PT to
  **2026-08-31 17:00 PT**.
- The closing time is **2026-09-01 02:00 CEST (Europe/Madrid)**.
- Credits, trials and budget alerts are not a safe zero-cost control. BuildProof
  will not request or rely on them under `ZERO_COST_ONLY`.

## Taskmaster requirement

- The entry must be an autonomous, event-driven, multistep workflow that acts;
  a text-only chatbot is insufficient.
- It should observe a change, decide and route the next step, interact with
  applications and finish background work without step-by-step guidance.
- BuildProof targets this with bounded planning, execution, deliberate
  interruption, idempotent resume and evidence-derived verdicts.

## Mandatory cumulative stack

The project must use all three:

1. **Gemini 3.5 or newer** through the Gemini API or Vertex AI.
2. At least one listed Google agent framework/SDK: Google ADK, Google GenAI
   SDK, Antigravity SDK or GenKit.
3. At least one real Google Cloud infrastructure service. The official rules
   expressly include **Firestore** among the examples, alongside Cloud Run,
   Cloud SQL, GKE and Pub/Sub.

BuildProof's zero-cost candidate is Gemini 3.5 Flash through the Gemini
Developer API Free Tier, Google GenAI SDK and Firestore on Firebase Spark. A
real Firestore run was observed with the offline planner. Two later real Gemini
responses were received through the SDK, but both failed deterministic policy
validation and neither is a `PASS`. The cumulative qualifying path therefore
remains `HOLD`. Vertex AI and Cloud Run are `FORBIDDEN_NOT_USED`, so neither may
appear in final “built with” tags or claims.

As a project safety gate rather than an official-rule claim, Jan confirms the
model-key and Firestore project in the live provider UI; the guarded runtime
enforces equal local project values/hash. This remains
`NOT_PROVIDER_VERIFIED`, and ambiguity is `HOLD`. Independent read-only billing
checks before/after both live workflows must return exactly
`billingEnabled=false`.

The signed-in provider UI must visibly bind the selected project/key to Free
Tier and the same project to Spark/billing-disabled state before BuildProof uses
the stack. This is a conservative project gate, not a claim that the rules
mandate that particular proof method.

Operational observation, not a rule: the dedicated project was enrolled in
Firebase Spark, imported into AI Studio's Free Tier path and repeatedly observed
with Cloud Billing disabled. That setup does not guarantee future zero cost;
every live capture still stops unless the bounded before/after billing checks
remain false.

Cloud Shell/Web Preview can provide a private, visible environment for the
real Python UI during recording. It is temporary tooling, not production
hosting and not sufficient Google Cloud compliance by itself; the qualifying
infrastructure service is Firestore only after material use is observed.

## Required submission materials

- One category; BuildProof targets Taskmaster.
- English project description or English translation covering function,
  technology, data sources, findings and learning.
- GitHub, GitLab or Bitbucket repository URL. Public and private repositories
  are allowed; the official FAQ names judge-access addresses for a private
  repository.
- Step-by-step startup instructions and an architecture diagram.
- A public YouTube or Vimeo video in English or with English subtitles, with a
  maximum evaluated duration of four minutes.
- Real application action and visual Google Cloud backend proof; mockups,
  adapter code and slides alone do not qualify.
- A hosted-project URL only if available; BuildProof must omit it if the only
  runtime is a private, ephemeral Cloud Shell Web Preview.

The BuildProof video must therefore show the Cloud Shell console, the actual
UI start/interruption/resume path and corresponding Firestore document updates,
while hiding the key and project ID. A console screenshot without correlated
application action is insufficient.

## Eligibility, provenance, IP and publication

- Entrants must satisfy age, jurisdiction, sanctions/export, employment and
  conflict restrictions.
- Individual, team and organization entries are allowed; all participants must
  be eligible and named as required.
- Devpost account use and terms acceptance remain human/legal gates.
- Submitted work must be created during the Submission Period. Permitted prior
  libraries, frameworks, templates and AI-assisted coding must be disclosed.
- Third-party code, content and integrations require rights and license/terms
  compliance.
- Entrants retain project IP while granting the evaluation/promotional license
  described in the Official Rules.

No rule fact authorizes Codex to accept terms, disclose identity, publish the
repository/video or submit without the remaining human review.

## Judging and prizes

- Stage One checks completeness, viability, challenge fit and requirements.
- Stage Two weights Innovation & Operational Utility 40%, Architectural
  Discipline & Tech Stack 30%, and Demo & Production Readiness 30%.
- Optional bonuses do not justify spending, additional public disclosure or
  unsupported claims.
- The listed prizes do not imply any probability or promise of winning.

## Conservative resolutions

- Where schedule pages differ, use the Official Rules for the deadline.
- Treat the exact Gemini model ID as `PENDING_LIVE` until the provider returns
  it in the qualifying record.
- A private repo can comply only with actual judge access; BuildProof's local
  automation may still report `HOLD` until access is independently verified.
- Keep the critical start → interruption → resume → verdict sequence continuous
  even if non-critical loading is cut.
- Freeze repository, video and linked artifacts through evaluation unless the
  official rules clearly allow a change.
- If any Free Tier or Spark path requests billing, paid trial activation,
  credits or an upgrade, abort and keep the stack gate `HOLD`.

## Official URLs

- [Official Rules](https://allthingsagentichackathon.devpost.com/rules)
- [Overview](https://allthingsagentichackathon.devpost.com/)
- [FAQ](https://allthingsagentichackathon.devpost.com/details/faqs)
- [Resources](https://allthingsagentichackathon.devpost.com/resources)
- [Schedule](https://allthingsagentichackathon.devpost.com/details/dates)
- [Updates](https://allthingsagentichackathon.devpost.com/updates)
- [Pre-submission self-check](https://allthingsagentichackathon.devpost.com/updates/45852-give-your-project-a-self-check-pro-tips-inside)
- [AI-assisted coding clarification](https://allthingsagentichackathon.devpost.com/forum_topics/44847-use-of-ai-assisted-coding-tools)

This is operational guidance, not legal advice. Recheck the live rules and
authenticated form immediately before final authorization.
