# 0003: One engine with use-case packs, and a person approves AI work

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

The platform serves more than one use case: security operations (Wazuh alerts) first, IT service management (tickets and knowledge articles) second. Decision record 0002 split the code into one package per layer, but did not say where the code for each use case goes. Without a rule, the first use case leaks into the shared layers, and the second use case means editing all of them.

The platform also produces verdicts and actions that affect other systems, such as creating an ITSM ticket. It needs a rule for which of these can happen without a person.

## Options considered

For use-case code:

- **Spread use-case code through the layers:** Wazuh parsing in ingestion, Wazuh filters in retrieval, Wazuh prompts in the agent. Quick for the first use case. The second use case then changes every layer, and nothing shows which code is shared.
- **One engine and one pack per use case:** the layers hold only shared machinery. Everything specific to a use case (connector, mapping to the common shape, field list, checklists, prompts, tools, actions) lives in a pack that follows a contract. More design work up front, before there is a second use case to test it against.

For AI output:

- **Low-risk actions run on their own:** fast, but "low risk" has to be judged for each action, and a wrong judgement acts without anyone seeing it.
- **A person approves everything first:** safest, but slow for small changes that are easy to undo, such as setting a ticket's category.
- **Approve before by default, review after for small changes that are easy to undo:** the platform prepares everything, and a person decides. Changes that only edit a record can run first, and a person checks and corrects them afterwards.

## Decision

- The code is a fixed engine plus one pack per use case. The engine never imports a pack and has no code for a particular source. The entry points (API and worker) load the enabled packs from configuration and hand them to the engine. The package layout from 0002 gains `packs` and `worker` for this.
- AI prepares, a person decides. Drafts and actions wait for approval by default. A pack may mark an action "review after" only when it changes a record and is easy to undo.
- Every approval, rejection and correction is stored with who made it and when. Only verdicts a person has confirmed are used as past cases in later investigations.
- For typed questions, the model fills in a search form built from the pack's field list. The person can see and edit the filters before the search runs.

## Why

- The second use case becomes a test of the design: if adding it needs an engine change, the engine has learned something specific to one source.
- Approval by default fits a portfolio project shown to employers in security and IT: the platform never acts on its own judgement where it matters.
- Corrections that people make are the data for measuring how often the AI is right.

## Consequences

- The engine is built first. It is tested against real Wazuh alerts saved in Phase 1 and against runbooks written in Phase 1. The live Wazuh connector comes after the engine.
- The pack contract has to be designed in Phase 0, together with the other interfaces.
- The import rules in `pyproject.toml` check that the engine never imports a pack and that packs never import each other.
- Revisit if a use case needs actions too fast for a person to approve, or if the pack contract keeps changing with each new pack.
