# Issue tracker

[GitHub Issues for `deliro/tailtec`](https://github.com/deliro/tailtec/issues)
is the source of truth for issues and specifications.

## Structure and operations

- Put the feature specification in a GitHub issue and link its implementation issues.
- Apply triage labels as defined in [Triage labels](triage-labels.md).
- Post discussion and progress updates as issue comments.
- "Publish to the issue tracker" means create or update an issue in `deliro/tailtec`.
- "Fetch the relevant ticket" means read the GitHub issue and its comments. Use
  the issue URL or resolve `#<number>` in `deliro/tailtec`.

## Wayfinder

Tickets managed by `/wayfinder` use a separate lifecycle:

- Keep the map in a GitHub issue with Notes, Decisions-so-far, and Fog sections.
- Create child tickets as GitHub issues linked to the map. In each issue body,
  record `Type:` (`research`, `prototype`, `grilling`, or `task`), `Status:`
  (`open`, `claimed`, or `resolved`), and the GitHub issue references under
  `Blocked by:`. A ticket is unblocked when every blocker is resolved.
- The frontier is the lowest-numbered child ticket with status `open` and no
  unresolved blockers.
- Before starting work, update the issue body to `Status: claimed`.
- To resolve a ticket, post the answer as an issue comment, update the issue
  body to `Status: resolved`, and close the issue. Add a brief finding with a
  link to the ticket in the map's Decisions-so-far section.
