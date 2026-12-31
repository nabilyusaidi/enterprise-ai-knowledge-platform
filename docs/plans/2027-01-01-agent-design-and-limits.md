# The design and the first limits for the AI agent

- **Status:** Approved by the project owner on 2027-01-01
- **Issue:** #107

**What you'll get:** A decision record (0009) with the design and the limits, and issues that match it. Then Phase 5 can start.

**How:** Ask Wazuh directly with each person's own Wazuh login, and save only the alerts used in a report. Instead of: keeping our own copy of all alerts, which found no extra evidence and is most of our code.

**Tried first**

- **Size:** the smallest version of the additions is 146 lines, under the limit of 300. A finished version is an estimated 315 to 505. Part of that, the login and saved evidence, is needed in both designs.
- **Limited user:** saw no alert from another group on a temporary Wazuh. Two unusual kinds of request leaked a machine name and a count, so the tool sends only fixed kinds of search.
- **Same searches:** 330 of 330 gave the same result from Wazuh as from the sample files.

**Not tried:** Limited users on the live lab, a real second system, and removing code. The first new issue tests the live lab. If it fails, we stop before removing the copy.

**Build order**

1. Live Wazuh search, with the limited-user test.
2. Remove document search and embeddings. Runbooks are read from files.
3. The checks of #113, scored on the kept-aside alerts.
4. Remove the copy of the alerts, after 1 and 3.

**Issues**

- **Close:** #77 to #80 and #23. Close #101 and #103 with step 4.
- **Change:** #81, #91, #102, #111, #113, #114, #117.
- **New:** steps 1, 2 and 4, the future of the job table, and one for each change to the checklist or report.

**Not included:** Building or removing anything, choosing the language model, and sessions with analysts. The record says that no analyst tested the limits or our report.

**How it will be proved:** Every "Done when" line of #107 is checked against the record and the issues.

**Your decisions**

1. **Design:** ask Wazuh directly, although a finished version may pass 300 lines? Suggested: yes.
2. **Verdict:** the analyst sees the evidence, records a verdict with a reason, and only then sees the tool's verdict? Suggested: yes.
3. **First limits?** Suggested:

   | What | Limit |
   | --- | --- |
   | Time saved | At least 30%, against similar alerts done by hand |
   | Right verdicts | At least 24 of 30 kept-aside alerts |
   | Real attack called noise | None. One in real use stops all "noise" suggestions until it is fixed |
   | Same verdict as the analyst | At least 67% |
   | Text approved unchanged | At least 30%. Above 95%, test with wrong drafts whether people still check |
