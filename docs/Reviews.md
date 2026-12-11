# Reviews of mikrotik-gate

This page records independent reviews of the crate: who looked, at which version, at what, and
what came of each finding. A review here is a reading of the code and its documents by someone,
or some model, other than the author of the change. It is not an audit by a security firm unless
the entry says so.

No independent review of this crate has been recorded.

## How a review is done

- **One version, named.** A review is of a commit or a released version, and says which. Findings
  are checked against that version's code, not against a description of it.
- **A stated scope.** The whole crate, or a part: the policy and the floor, redaction, the parser,
  the SSH transport, the documents. What was not looked at is said too.
- **The frame is the specification.** `spec/SPEC-mikrotik-gate-v1.md` and `spec/FILTER-v1.md`
  say what the crate must do; `docs/API.md` says what it promises. A finding is a place where the
  code does not hold one of them, or where they do not hold up.
- **Read only.** A reviewer reports; changes are made afterwards, each as its own commit.
- **Findings come as [SECURITY.md](../SECURITY.md) asks of a report:** the file and line, what the
  code does there, why that is wrong as a concrete consequence, and how to see it.

## What an entry holds

| Field | What it says |
|---|---|
| Date | When the review was done |
| Reviewer | Who or which model reviewed, and whether a person checked the findings |
| Version | The version or commit reviewed |
| Scope | What was reviewed, and how: code, security, design, documents |
| Findings | How many, by weight: what breaks a guarantee, what is wrong, what is a remark |
| Outcome | For each finding: the commit that fixed it, or why it was not acted on |

## How findings become fixes

1. Each finding is given a line in the entry, in the reviewer's words, shortened.
2. A finding that holds is fixed in a commit of its own, whose message says what was wrong and
   names the review; `CHANGELOG.md` records the change as any other.
3. A finding that does not hold is answered in the entry, with the reason.
4. The entry is complete when every finding has a commit or a reason.

## Entries

| Date | Reviewer | Version | Scope | Findings | Outcome |
|---|---|---|---|---|---|
