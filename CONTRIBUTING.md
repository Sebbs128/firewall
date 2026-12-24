# How to contribute

Welcome, and thanks for your interest in contributing to this project.
By this point, I assume you

- have at least skimmed the [README](README.md)
- are a (human) .NET developer
- have some interest in security
- are familiar with what YARP is, and may have even used it.

tl;dr for the below (but please read in full)

- be collaborative
- be specific
- use your own words and work

## Feature Requests

New features are great, but they take time to figure out how they should work, and more time to build them.

Before creating a new issue for a feature request, let's hammer out some of the interest and details first.

- Search existing discussions and issues first, so we're not retreading the same conversations
- Create a new [discussion](https://github.com/Sebbs128/firewall/discussions) with the idea.
- Be specific about the conditions and behaviour
- If you are a vendor looking to have this project integrate with your offerings, please
  - provide up-to-date technical documentation
  - have a free (even if cut-down or light-weight) SKU available for development and testing
  - be responsive to questions

## Bug Reports

- Before creating a new bug report, search the issues for relevant issues (even if the existing issue is closed)
  - If there is an existing issue, please reply in it with relevant additional details only
- Describe the expected behaviour, and the actual behaviour experienced
- Provide any relevant exception messages and stack traces.

## Security and Vulnerability Reports

- As with bug reports, search existing issues first
- Familiarise yourself with the [Security Policy](SECURITY.md), and the notes in this document regarding the use of [Generative AI](#use-of-generative-ai)

## Submitting a PR

- Before submitting a pull request, there should first be an issue created and discussed.
  - PRs opened without a linked issue will be immediately closed (sorry).
- Keep PRs focused to the linked issue.
  - Separate smaller PRs later for refactoring or improvements are preferrable to a large PR that takes longer to review.
- Always add tests and xmldoc for your code.
- Follow the existing style, and address build warnings and messages. The `.editorconfig` will help you here.
- Ensure that you understand the code changes you have submitted

## Use of Generative AI

Contributions made by LLMs or generative AI will not be accepted. This applies to all types of contributions, such as (but not limited to)
- discussion threads
- opened issues
- submitted PRs
- submitted security reports

Obviously I cannot restrict or monitor what you do on your own machine.
Good faith efforts to contribute won't be discouraged.
If you do use any form of generative AI locally when working on your contribution to this project,
please state what was used and what it was used for so we can set our expectations and target guidance.

However I'm not interested in wading through excessive and excessively verbose submissions from anyone
looking to pad their own reputation by offloading the cognitive work to maintainers like myself.

Any signs or smells of its use may result in
- discussions and issues being closed and deleted
- PRs being closed and branches deleted
- reporter credit being removed (if the report is even evaluated)
- being banned from further contributions
