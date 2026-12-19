# Issue tracker: Local Markdown

Issues and specifications live in `.scratch/`.

## Structure and operations

- Feature directory: `.scratch/<feature-slug>/`.
- Specification: `.scratch/<feature-slug>/spec.md`.
- Issues: `.scratch/<feature-slug>/issues/<NN>-<slug>.md`.
  Each issue has its own file; numbering starts at `01`.
- Triage status: a `Status:` line near the top of each issue file.
  Values are defined in `docs/agents/triage-labels.md`.
- Append comments to the end of the file under `## Comments`.
- "Publish to the issue tracker" means create the corresponding local file.
- "Fetch the relevant ticket" means read the file at the referenced path.
  Resolve issue numbers within the feature directory; ask which feature
  when the reference is ambiguous.

## Wayfinder

Tickets managed by `/wayfinder` use a separate lifecycle:

- Map: `.scratch/<effort>/map.md`, with Notes, Decisions-so-far, and Fog sections.
- Child tickets: `.scratch/<effort>/issues/<NN>-<slug>.md`.
- `Type:` is `research`, `prototype`, `grilling`, or `task`.
- `Status:` is `open`, `claimed`, or `resolved`.
- `Blocked by:` lists blocker ticket numbers.
  A ticket is unblocked when every blocker has status `resolved`.
- Frontier: the first ticket by number with status `open` and no unresolved blockers.
- Before starting work, write `Status: claimed` and save the file.
- To resolve a ticket, append the answer under `## Answer`, write
  `Status: resolved`, and add a brief finding with a link to the ticket file
  to the map's Decisions-so-far section.
