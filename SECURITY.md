# Security policy

VanLLM sits between applications and model providers, and its guardrails,
keys, and budgets are only worth something if they cannot be bypassed. Reports
of anything that undermines them are very welcome.

## Reporting a vulnerability

**Please do not open a public issue, pull request, or discussion.**

Report it privately through GitHub: on the repository's **Security** tab,
choose **Report a vulnerability**. Only the maintainers can see the report.

Please include:

- What is affected: the service (gateway, guardrail, management, Helm chart,
  Compose files), and the release or commit.
- How to reproduce it: the requests, the policy, and the configuration.
- What an attacker gains, and what they need first (an API key, network access
  to an internal service, and so on).
- Whether it is already public anywhere.

## What happens next

VanLLM is maintained by a small team, so these are honest targets rather than
guarantees:

- We acknowledge the report within 5 working days.
- We confirm whether it is a vulnerability, and how severe, within 14 days.
- We aim to release a fix within 30 days for critical and high severity
  issues, and within 90 days otherwise, and keep you updated on progress.
- We publish a GitHub security advisory with the fix and credit you, unless
  you prefer not to be named. Please keep the details private until then.

## Supported versions

VanLLM is before 1.0. Security fixes go into the latest release and the
`master` branch only.

## Scope

In scope: anything that defeats a control described in the
[threat model](docs/security/threat-model.md), for example:

- Using the gateway without a valid key, or acting as another tenant.
- A guardrail verdict not being applied: blocked content reaching the model or
  the caller, or redacted content reaching either unredacted.
- Getting around a key's scope (models, rate limits, budget) or a tenant's
  budget.
- Requests that are not audited, or usage that is not recorded.
- Secrets or other tenants' data leaking through responses, logs, metrics, or
  errors.
- Unsafe defaults in the Helm chart.

Not vulnerabilities, but welcome as regular issues:

- A guardrail model missing a particular prompt. Models are imperfect; open an
  issue with the example. If it shows a way past the pipeline itself rather
  than a model's judgement, report it privately.
- Deployments that break the
  [requirements for operators](docs/security/threat-model.md#6-requirements-for-operators),
  such as exposing internal services or using the `local-*` default secrets.
  The Docker Compose stack is for local use only.
- The [known gaps](docs/security/threat-model.md#5-known-gaps) already listed in
  the threat model, unless you found a worse consequence than it describes.
- Vulnerabilities in dependencies with no VanLLM specific impact; please
  report those upstream.
