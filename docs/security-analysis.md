# Code-security analysis: levels 2–5

The five-level product roadmap is in [PROJECT_CONTEXT.md](../PROJECT_CONTEXT.md). Levels 2–4 add bounded static rules to the level-1 declaration scanner, for ZIP and GitHub imports without executing code or installing dependencies. Level 5 is a separate optional controlled lab workflow. Neither is exhaustive security verification.

## Level 2: authentication implementation

Supported source patterns include:

- PyJWT / python-jose decoding with signature verification or expiration verification explicitly disabled; literal local options dictionaries, basic dictionary assignments, and simple updates are followed.
- An explicit `none` algorithm, or allowed algorithms derived from request data/unverified JWT metadata.
- Symmetric JWT keys embedded as source literals, plus literal Django `SECRET_KEY` and weak preferred Django password-hasher configuration. Finding metadata omits key values; the access-controlled code viewer shows the uploaded source to its personal owner or current company members.
- Unverified claims reaching a supported identity/database lookup. Reading an unverified header solely for inspection is not automatically treated as a flaw.
- A success-like exception fallback around JWT decoding. This is a suspected fail-open path; how its caller interprets the value still matters.
- Password-like request data reaching MD5/SHA-1, a direct password comparison, a password database criterion, or a password attribute without a resolved hashing API. Supported framework hash/verify APIs and file checksums are distinguished from these patterns.

Routes are connected to local helpers and source authentication references. Applied decorators returning a simple nested wrapper are inspected. Untouched/unreachable functions are not a whole-repository SAST scan. External credential validators, dynamic options, implicit framework behavior, KDF parameters, every possible JWT library, and complex factories remain incomplete. A recognized verifier call does not demonstrate valid issuer/audience/role enforcement.

## Level 3: authorization enforcement

The reader follows straightforward request/path/query/body values, assignments, and local helper arguments into supported Django ORM / Flask-SQLAlchemy query patterns, Django object lookup shortcuts, and explicitly typed SQLModel/SQLAlchemy `Session.get()` calls.

A potential object-access finding identifies the input and database operation when an identifier is caller-controlled and no matching actor filter or recognized owner denial was resolved before use. A login requirement alone does not establish record ownership. Filters on another query, owner IDs supplied by the caller, exclusion filters, comparisons that merely log, conditional checks, and checks after use do not get unconditional guard credit.

Simple owner comparisons with an unconditional rejecting branch can establish an observed guard in the covered flow. Supported query scope is tracked through simple chains. A resolved `check_object_permissions()` call is evidence to review, not proof that the configured policy checks ownership. Declared dependencies provide candidate principal identities; their credential correctness remains a separate level-2 question.

Assignments of request data to staff/superuser/role/permission fields are flagged when no supported dominating staff check or effective declared DRF `IsAdminUser` policy was resolved. This is not a general role-policy inference engine: path names such as `/admin` alone do not establish an administrative requirement.

Public records, intentionally delegated access, custom policies, row-level database security, serializers, signals, general SQL expressions, `Q` objects, cross-service authorization, model-field dataflow, expanded keyword dictionaries and arbitrary control flow can require review. Loops and branches are inspected conservatively; this is not a complete path-sensitive program verifier. Additional ordinary vulnerability classes belong to level 4, and controlled proof of a bypass belongs to level 5.

## Level 4: unsafe code and input handling

The bounded interpreter follows supported endpoint inputs, request fields, assignments and local helper calls into these operations:

| Rule | Supported operation | Important boundary |
| --- | --- | --- |
| `code.sql-input` | Raw SQL on known DB connections/cursors, typed SQLModel/SQLAlchemy sessions and supported ORM `.raw()` / `.extra()` | Tainted SQL statements/fragments are flagged; separate bound parameter values are not. Dynamic DB wrappers remain unresolved. |
| `code.shell-input` | `os.system` / `os.popen`, subprocess with resolved `shell=True` | User input in a literal executable's ordinary argument vector is not treated as shell injection. |
| `code.executable-input` | Caller input in the executable position of a literal subprocess argument vector | Custom executable allowlists are not proven. |
| `code.eval-input` | Request data reaching supported `eval` / `exec` calls | No Python code is executed by analysis. |
| `code.deserialize-input` | pickle/dill/marshal load APIs | Library behavior and subsequent use matter; these calls are never tested with exploit objects. |
| `code.yaml-input` | `yaml.load` with recognized unsafe or missing loader | SafeLoader/CSafeLoader and `safe_load` are distinguished. Missing-loader behavior is version-dependent. |
| `code.file-path-input` | `open`, Flask `send_file`, supported pathlib file access | `resolve()` alone does not establish confinement; recognized safe-join APIs with a fixed root are distinguished. Symlinks and OS permissions are not proven. |
| `code.outbound-url-input` | Supported requests/httpx clients and urllib `urlopen` | A caller-derived destination is a potential SSRF concern; actual allowlists, redirects, DNS and network policies need review. |

Findings link request inputs, local helper calls and sink operations to original paths and lines. Custom sanitizers, expanded kwargs, indirect object methods, external wrappers, full branch sensitivity, stored-input flows and arbitrary data structures are incomplete. A supported safe API only changes that rule's evidence; it does not certify the route. `code_analysis_version: 2` introduced level 4; the current trace/guidance release is version 3. Older reports need re-import for the new fields.

Reference behavior: [Python SQL placeholders](https://docs.python.org/3/library/sqlite3.html#sqlite3-placeholders), [subprocess security](https://docs.python.org/3/library/subprocess.html#security-considerations), and [PyYAML loading](https://pyyaml.org/wiki/PyYAMLDocumentation).

## Level 5: controlled runtime verification

This is an optional source-bound canary test, separate from static findings and the older HTTP probes. It never launches uploaded projects or installs their dependencies. The operator must separately deploy an isolated read-only test target, own authorization to test it, and provide two disposable bearer identities plus one synthetic record private to its owner. The frontend requires explicit confirmation. Guardian does not generate SQL/RCE/file exploit payloads or test arbitrary production targets.

`POST /projects/{id}/verifications` accepts a UUID request ID, the current source SHA-256 and endpoint ID, a target origin, path/query test values, identity path, owner/other bearer credentials, private marker and three confirmations (`authorized`, `isolated_read_only_lab`, `expected_private`). JSON selectors default to `id` for identity, `owner_id` for record ownership and `guardian_canary` for the marker; dotted object keys are supported. No arbitrary request methods, headers or bodies are accepted. `GET /projects/{id}/verifications?endpoint_id=...` returns up to 20 current-source results for the project owner.

The target must be a literal-loopback origin enabled by backend `VERIFICATION_ALLOWED_ORIGINS` (default `http://127.0.0.1:8013`). The selected operation must be a resolved GET path; encoded/navigation/mutation-like paths are rejected. Credentials must be distinct bearer tokens of 16–4096 printable non-space ASCII characters. The marker must be 16–128 characters. Use disposable tokens and synthetic IDs, not private data in request paths. Redirects, proxies and shared session cookies are disabled. An origin has a 10-second launch cooldown. UUID retries reuse the saved reservation instead of sending another set of requests.

At most eight sequential GETs run, each with a 2.5-second deadline and 32 KiB response limit:

1. Anonymous `GET /.well-known/api-guardian-lab` must return JSON `{"api_guardian_lab":true,"read_only":true,"source_sha256":"<current upload hash>"}`. No bearer credential is sent until this matches. This is a target declaration, not independent verification of deployed code or isolation.
2. Anonymous identity request must be rejected with 401/403.
3. Owner identity must authenticate and supply a scalar identity.
4. Other account must authenticate and supply a different identity.
5. Owner's resource response must match both its identity and the supplied synthetic private marker.
6. Request that same resource anonymously.
7. Request it with the other account's valid credential.
8. Request it with an altered JWT signature, or a generated invalid bearer token for opaque credentials.

A 200 response matching both the owner's identity and canary under an unauthorized test identity is **demonstrated** exposure relative to the operator's private-record expectation. 401/403/404 means **not reproduced in this test** only. Failed controls, unrelated data, redirects, unsupported response formats, transport failures and limits are **inconclusive**. Overall status prefers demonstrated evidence, then inconclusive, then not reproduced. Static findings are not automatically marked verified by these results; only this resource and access behavior were tested.

Results store timestamps, endpoint/source identity, outcome explanations, redacted request URLs, HTTP statuses, bytes inspected and timing. Tokens, marker values, authenticated identity values and response bodies are not saved. Secrets are cleared from the UI after each attempt and are absent from validation errors. Query values are redacted from saved URLs. History requires personal ownership or current company membership, is hidden when source changes, and deleted with the project. Interrupted reservations become inconclusive when history is read after 35 seconds. They are not evidence of successful protection.

The trusted `app.verification_lab` provides protected, missing-ownership, anonymous and broken-token variants of one synthetic record. Its adjacent upload ZIP is generated by `examples/build_verification_fixture.py`. Start it only as documented in the README; it runs repo-owned fixture code, never an uploaded application. External labs need the same controls/attestation protocol and may use the selector fields to adapt JSON response shapes. Mutating operations, cookie-based identity, regex/dynamic paths, general authorization policies and exploit verification for level-4 classes require future work.

## Reading results

The project dashboard prioritizes unique static findings by severity, confidence in the pattern, and linked endpoint count. It separately displays current-source runtime observations and dependency matches. It is not a single safety score. Runtime history is bounded to 20 recent runs; an absent or rejected test does not prove protection.

Current findings (`code_analysis_version: 3`) include up to six structured evidence paths. Each path links a supported input through local helper call sites to the flagged operation, with original uploaded paths and lines. Findings without a caller input (such as a source-literal key) have operation evidence without an invented input. Multiple paths are bounded approximations; they do not prove that every branch is executable. The existing depth/step limits still apply.

Rule-specific fix guidance includes steps, an illustrative safer example, assumptions and validation tasks. It is deterministic, not an AI-generated patch, and does not modify files. Examples must be adapted to the actual framework, database, authorization policy and deployment. Operation links point to real source; example code is explicitly labeled illustrative and is not given invented project line numbers.

Dependency analysis is separate from source-to-sink findings. The local inventory reads supported manifests without resolving/installing dependencies. The explicit scan action queries [OSV's batch API](https://google.github.io/osv.dev/post-v1-querybatch/) with exact declared package coordinates and retrieves bounded advisory details under the [OSV schema](https://ossf.github.io/osv-schema/). Only OSV-supplied severity labels are used; CVSS vectors are not converted or guessed. Fixed events are shown only for the matching package/ecosystem and may belong to different release branches. Withdrawn records are omitted after retrieval. Partial/paginated/incomplete lookups remain explicit; a failed batch preserves previous saved results. Source changes during lookup prevent stale saves. Package reachability, deployment versions, lockfile authenticity and complete ecosystem coverage are not established. See README for supported formats, privacy details and limits.

- **Severity** describes the potential impact under the finding's assumptions.
- **Confidence** describes the recognized static pattern, not the probability of successful exploitation.
- **Evidence** links caller input, helper calls and operations to original project paths and line numbers.
- **Further review required** means the source checks have not established security. A zero finding count is not a safety certificate.
- Level-1 authentication declarations remain separate from level-2/3/4 code findings. A route can declare authentication and still contain a suspected implementation or authorization weakness.

Unique findings are saved with the access-controlled project report. Endpoint associations are capped at 100; remaining unique findings appear under additional project code findings. The overall finding limit is 1,000 and the interpreter has a 400,000-step budget with local call depth capped at six. Complexity-limit failures preserve the previous successful report and source. Re-import older projects to populate these new checks.

## Validation

Regression cases cover vulnerable and guarded examples, JWT options and aliases, header-only inspection, password checksums versus password hashing, helper/file traces, scoped queries, checks after materialization, checks after use, conditional/wrong-object guards, permission hooks, role assignment and inherited DRF policies. Browser tests exercise findings, filtering, persisted reports and exact highlighted source lines. New tests also cover level-4 input/sink traces and safe argument positions, level-5 controls, all four trusted lab variants, redirect/limit/timeout failures, secret redaction, cooldowns, source staleness, ownership and idempotency. Browser tests run the real trusted lab to demonstrate cross-account exposure and inspect saved history on desktop/mobile. These tests validate the supported rules; they are not an exploit campaign against uploaded projects.

Reference semantics: [PyJWT decoding](https://pyjwt.readthedocs.io/en/stable/api.html), [Django password APIs](https://docs.djangoproject.com/en/5.2/topics/auth/passwords/), and [DRF object permissions](https://www.django-rest-framework.org/api-guide/permissions/#object-level-permissions).


## Expanded coverage and reproducible scanner evidence

Analysis version **4** adds bounded Connexion support. Literal `connexion.App`, `FlaskApp` and `AsyncApp` registrations map bundled OpenAPI JSON/YAML `operationId` values to unambiguous uploaded Python handlers. Supported controller extensions, literal specification directories/base paths, import reexports and local credential validator references retain the registration, specification and handler paths/lines. Security declarations alone do not establish authentication enforcement. Referenced API documents are saved privately alongside Python source for review.

Dynamic specification paths, custom resolvers, external handlers, ambiguous modules and unsupported documents produce manual-review notices. This is not complete Connexion coverage. Uploaded code is never imported or executed. Existing archive size/file limits apply; at most 100 candidate JSON/YAML documents of at most 1 MB each are retained during parsing, and only referenced specifications are saved.

The code analyzer also recognizes supported global SQLAlchemy/SQLite database constructors and follows imported static/class helper methods within its existing bounded call depth. Arbitrary dynamic dispatch, custom sanitizers, SQL abstractions and runtime authorization remain incomplete. Re-import saved scans from earlier analysis versions to run these checks; historical reports are not silently rewritten.

From `backend/`, run `uv run --locked python evals/run_scanner.py --output evals/results-local.json`. The labelled corpus checks seven unsafe/safe pairs, expected entry points and original source citation bounds across FastAPI, Flask, Django and Connexion. [Recorded results](../backend/evals/results-2026-11-30.json) passed **14/14 cases**, with seven target-rule true positives, no target-rule false positives and no target-rule false negatives. This small, implementation-owned regression corpus does not measure general scanner accuracy.

The same record includes a public VAmPI archive pinned to commit `f16052dce83f05847133ec98f01c5193a41de7d8`: all **14 independently listed method/path pairs** were found, with **8 potential findings** and selected known SQL/password rules present. The eight findings are not eight independently verified vulnerabilities. To repeat, download the pinned archive from the [upstream repository](https://github.com/erev0s/VAmPI/tree/f16052dce83f05847133ec98f01c5193a41de7d8), then pass `--vampi-archive /path/to/archive.zip` to the runner. No uploaded dependencies or handlers are executed.
