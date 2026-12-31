# Corrections to Sprints 2 to 5

- **Status:** Approved by the project owner on 2026-12-31

**What you'll get:** Nothing is rebuilt. One runbook error is corrected now, one access gap gets its own issue, and smaller gaps are added to the issues that will touch those parts.

**How:** Fix a part when the work that uses it is built. Instead of: reworking storage and the contracts now, which could be wasted if #107 leads to a simpler design.

**Tried first**

- **Saved action, evidence restricted later:** a person without access could still read it, in the queue and when opened.
- **A fix that keeps the last access label of deleted items:** hid the action in the queue in every restricted case, also when an alert was deleted and read in again. Actions with unchanged evidence stayed visible.
- **Hidden zero character in an action's result:** it is stored and read back correctly, but every database search inside that column then fails.

**Not tried**

- The fix when one saved action is opened directly, and its speed with many actions: tested in the new issue.

**Build order**

1. Correct the runbooks, in Sprint 7.
2. Close the access gap, before #114.
3. The added lines are built with #91 and #110 to #114.

**Not included:** Changes to the record tables. They wait for the choice in #107.

**How it will be proved**

- A test fails on the old runbooks and passes on the corrected ones.
- Restrict, delete and read in an alert again: the saved action is hidden each time, in the queue and when opened.
- Delete an alert whose access never changed: the saved action stays visible.

**Your decisions:** None
