# Chat history retention — DECIDED 2026-11-17: 30 days, automatic purge

> **Decision (owner):** chat history is kept one month, then deleted automatically (rule `chat_days: 30` in `naica/retention.py`; messages older than the window, then empty sessions older than the window; an active session is never removed). The analysis below is kept as the record of the options considered.

**Behaviour before this decision: NO AUTOMATIC PURGE.** `chat_sessions` and `chat_messages` are not covered by any retention rule. This document only frames the decision that belongs to the owner of the data.

## What exists
Reference snapshot: 31 sessions, 62 messages, 2 distinct users, 2026-06-13 to 2026-07-09 (tiny today). Messages store the full text (`content`), the sources used (`sources_json`) and AI metadata (`ai_meta_json`). Sessions carry the username.

## Questions only you can answer
| # | Question | Why it matters |
|---|---|---|
| 1 | **Privacy**: may a conversation contain personal or confidential data (credentials pasted by mistake, names, incident details)? | Decides whether indefinite keeping is acceptable |
| 2 | **User deletion**: may a user delete their own sessions? Must deleting a user remove their history? | There is no deletion path today |
| 3 | **Audit need**: must AI answers that influenced an operational decision be reconstructible? | If yes, `ai_meta_json` and `sources_json` may need a longer life than the text |
| 4 | **AI context need**: is old history ever fed back to the model? | If not, old text has no functional value |
| 5 | **Remote AI**: is any conversation sent to a non-local model? | Raises the privacy stakes (the project already distinguishes local from remote AI) |

## Options (none chosen)
- **A. Keep everything** (today). Zero risk of losing evidence; privacy exposure grows with time.
- **B. Time-based purge of message text** (e.g. 180 days), keep session metadata and `ai_meta_json`: protects privacy, keeps an audit skeleton.
- **C. User-controlled deletion + B**: a user can delete a session; an admin policy purges the rest.

Whatever is chosen: batched deletes with commit between batches, per-table isolation, a `retention_runs` journal row, a dry-run first, and a test that a purge never touches a session younger than the window. The existing retention engine (`naica/retention.py`) already provides these mechanics; adding a rule is a few lines **once the decision exists**.

## Recommendation
Decide questions 1 and 5 first: if conversations can hold confidential data or reach a remote model, option C is the safe default; otherwise A can stay until the volume matters. Until you answer, nothing is purged.
