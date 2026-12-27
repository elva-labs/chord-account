# Working in this repository

This is the server side of Chord's optional account: an OpenID Connect issuer that signs people in with GitHub, and a sync API that stores what their machines send it. The README says what it is; `docs/design.md` says how it works and is what every part here is built to. Read the section for the part you are changing before changing it, and change the design in the same commit when the code departs from it.

## The rules

- **The server never holds a key that opens what it stores.** Everything synced is encrypted on the machine before it is sent. The issuer and the API see ciphertext, sizes, times and the few cleartext fields the design names, and nothing else. A change that would give either of them a key, a plaintext, or a field the design does not name is a change to the design first.
- **Store the least that works.** No email, no GitHub login, no name, no picture, no IP address in a table or a log. The GitHub account is kept only as a keyed hash of its numeric id.
- **The wire crate is a contract.** Chord depends on it by git tag. Its serialized form is pinned by tests, and a pinned form changes only in a way the version before can still read. No cryptography and no AWS in it.
- **Comments describe the present state.** What is true now, never what changed or why the diff exists. That belongs in the commit message.
- **Every change is verified before it is pushed**, by the checks that cover it.
- **Deploying is CI's job, never a laptop's.** Nothing here is deployed by hand, and nothing assumes a developer has AWS credentials.

## Commits

- Conventional commits: `type: summary` or `type(scope): summary`, with the type one of feat, fix, docs, refactor, test, chore, ci, build or perf, and `!` after the type for a breaking change. The scopes are the parts: `wire`, `api`, `relay`, `issuer`, `infra`, `pages`, `ci`.
- A short subject, ideally under 72 characters, saying what changed and why.
- No hard-wrapped body: one line per paragraph, blank lines between.
- No AI attribution of any kind, no `Co-Authored-By` trailers.

## Docs

The docs are read by people who know nothing of how the project came to be. When writing or changing one:

- Write plainly. No punchlines, no rhetorical "if x, then y", no dashes standing in for a sentence break, no lines added to sell a point.
- Nothing that needs context the reader does not have: no plans, phases, earlier attempts, or answers to questions nobody in the doc asked.
- Do not reference source files or folder structure in the design; they do not stay current. Describe the mechanism instead.
- The README is the front page. It holds what a newcomer needs and links to the docs for the rest.
- Say a thing once and reference it from elsewhere.

## Layout

```
wire/          the shared request, response and record types (Rust, used by Chord)
relay/         the MQTT relay broker (Rust)
version/       Chord version comparison shared by the API and relay (Rust)
api/           the sync API, one Lambda function (Rust)
issuer/        the OpenID Connect issuer, one Lambda function (.NET)
issuer-tests/  its tests
infra/         the CDK app that deploys everything on AWS (C#), and in google/ the OpenTofu module for what Google holds
pages/         the static pages the browser sees during sign-in, and the legal pages
build/         scripts CI runs to build the functions
ops/           scripts the operations workflows run: blocking an account from the relay, and the relay probe; and the messages probe, run by hand
docs/          the design and the deploy notes
```

## Verifying

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
dotnet build ChordAccount.slnx
dotnet test --solution ChordAccount.slnx
cd infra && npm ci && npx cdk synth
```

Run the ones for what you touched. CI runs all of them. Tests that need DynamoDB run against DynamoDB Local in CI, which the AWS SDKs reach through `AWS_ENDPOINT_URL_DYNAMODB`.

## Conventions

- The API and the issuer share one DynamoDB table and its key shapes, which the design lists. A new item type is added to the design before it is written.
- A request or response the API speaks is a type in the wire crate, and the API uses that type. Chord and the API never disagree about a shape because there is only one.
- Every new field in a wire type is optional or has a default, and unknown fields are ignored, so an older Chord and a newer API, or the other way round, still talk.
- Versions of actions, toolchains and packages are the latest at the time they are written, looked up rather than recalled. Actions are pinned to the major tag.
