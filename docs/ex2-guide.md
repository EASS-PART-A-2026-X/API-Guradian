# EX2 guide and compatibility links

The documentation is now split into a general project README, shared setup instructions and separate course checkpoints:

- [Project overview](../README.md)
- [EX1 — Backend foundation](ex1.md)
- [EX2 — Browser and backend](ex2.md)
- [EX3 — AI and service integration](ex3.md)

This page keeps common links from earlier documentation working.

## First-time setup or dependency updates

See [manual installation](setup.md#first-installation) or [Docker](setup.md#docker).

## Start the existing project in PowerShell

See [daily startup](setup.md#daily-startup). Start only one instance of each service.

## Run locally

See [manual development](setup.md#manual-development). Accounts and data are created in the deployment you run; the original developer database and seeded demo team are not distributed with a fresh clone.

## API

See the [API reference](api.md) and native [interactive documentation](http://127.0.0.1:8000/docs).

## Run EX2 with the backend in Docker

The current [Docker workflow](setup.md#docker) runs the frontend, backend and independent AI service together. Host Node.js is not needed for that workflow. The backend-only Dockerfile remains in the repository as the evolved EX1 image, but its published port alone does not provide the browser interface.

## Verify EX2

See [tests](setup.md#tests) and the [EX2 demonstration](ex2.md#run-and-demonstrate).

## EX2 demonstration and submission

See [EX2 scope and walkthrough](ex2.md). No submission tag is recorded in this checkout; record actual submission/release evidence separately. This page does not assert a submission deadline or acceptance status.

## Troubleshooting

See [setup troubleshooting](setup.md#troubleshooting).

## Tests

See [test commands and boundaries](setup.md#tests).

## AI use

Codex assisted implementation, tests and documentation. The independent runtime AI feature is documented separately in [AI reviews](ai-review.md).
