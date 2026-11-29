# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report privately through GitHub: go to the repository's **Security** tab and choose **Report a vulnerability** ([direct link](https://github.com/saizul/form-spam-shield/security/advisories/new)).

Include:

- what is affected (token verification, a heuristic bypass with real impact, an adapter, the browser helper)
- steps or a proof of concept
- the version and runtime

You should get a first reply within 7 days. Fixes are released as a patch version and credited in the advisory unless you prefer otherwise.

## Scope notes

- Bypassing a single heuristic (for example writing spam that has no keywords) is expected and is not a vulnerability. Please open a normal issue with samples instead.
- Token forgery without the secret, timing leaks in signature comparison, crashes from crafted input, or secrets ending up in logs or responses are in scope.
