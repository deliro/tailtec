# Domain docs

## Layout

Single-context:

- Root `GLOSSARY.md`: domain terminology.
- `docs/adr/`: architectural decisions.

## Before exploring the project

Read `GLOSSARY.md` and the ADRs relevant to the area being explored.

If these documents do not exist, proceed silently without reporting their
absence or suggesting that they be created upfront. The `domain-modeling`
skill creates them as terms and decisions are agreed upon.

## Terminology

Use the terms defined in `GLOSSARY.md` in issues, proposals, hypotheses,
and test names, respecting any synonyms the glossary explicitly avoids.

If a concept is missing, check whether the project needs it.
Note justified gaps for `domain-modeling`.

## Architectural decisions

If a proposal contradicts an existing ADR, explicitly identify the decision
by number and explain why it should be reconsidered.
