# 0008: Qwen3-Embedding-0.6B on Text Embeddings Inference

- **Status:** Replaced by [0009](0009-ask-wazuh-directly.md)
- **Date:** 2026-12-29
- **Note of 2027-01-02:** the server, its guide and the tables for documents and embeddings are removed (#125). The text below is kept as it was, without the link to the guide

## Context

Search by meaning needs a model that turns text into embeddings. The worker needs it to store runbooks, and the API needs the same model for each question. Two things need deciding: which program runs the model, and which model.

The limits:

- The model runs on our own machine: a PC with 16 GB of memory and an RTX 3060 with 12 GB. The Wazuh lab runs on it too.
- Memory is the tightest part. About 5 GB was free with the lab running.
- The text is English, and the longest runbook has about 2,300 characters.

## Options considered

**Server**

- **Text Embeddings Inference (TEI) 1.10.1:** made for embedding models, with few settings, and also available for a CPU. It cannot run a chat model.
- **vLLM:** a widely used open-source server for chat models that can create embeddings too. It has more to set up, and its documentation says that embedding models are supported "primarily for convenience".
- **Ollama:** the easiest to install, and made mainly for chat models on a personal computer. It often runs compressed copies of a model, so results can differ from the original.
- **A library inside our own processes:** no extra service, but the API and the worker would each load the model and need the large AI libraries.

**Model**

- **Qwen3-Embedding-0.6B:** 1024 numbers per embedding, Apache 2.0 licence.
- **bge-m3:** 1024 numbers, MIT licence.
- **bge-base-en-v1.5:** 768 numbers, MIT licence. The smallest, with a limit of 512 tokens (pieces of words) per text.

## Measurements

[15 questions](../../samples/wazuh/questions.json), each with the runbook that answers it, over the eight runbooks. The runbooks were split at their headings, with the title in front of each part. "With prefix" puts the text that the model's makers recommend in front of the question. bge-m3 needs none.

| Model | Right runbook first | In the first three |
| --- | --- | --- |
| Qwen3-Embedding-0.6B, with prefix | 12 of 15 | 15 of 15 |
| Qwen3-Embedding-0.6B, no prefix | 11 of 15 | 14 of 15 |
| bge-m3 | 11 of 15 | 15 of 15 |
| bge-base-en-v1.5, with prefix | 9 of 15 | 13 of 15 |
| bge-base-en-v1.5, no prefix | 6 of 15 | 14 of 15 |

On TEI, one model at a time, with the Wazuh lab running:

| | Qwen3-Embedding-0.6B | bge-m3 | bge-base-en-v1.5 |
| --- | --- | --- | --- |
| GPU memory | 1.3 GB | 1.3 GB | 0.4 GB |
| Memory after loading | 1.0 GB | 3.3 GB | 0.7 GB |
| One short question (median) | 18 ms | 13 ms | 7 ms |

Fifteen questions can show that a model does not fit. They cannot separate two good ones: Qwen and bge-m3 are one question apart, which is a tie.

## Decision

- **Server:** TEI 1.10.1 in one container, called by the API and the worker through its `/v1/embeddings` path, which has the format of the OpenAI API.
- **Model:** `Qwen/Qwen3-Embedding-0.6B`, revision `97b0c614be4d77ee51c0cef4e5f07c00f9eb65b3`, with 1024 numbers per embedding.
- **Prefix, for questions only and never for documents.** It has two lines, and the second is `Query:` followed directly by the question:

  ```text
  Instruct: Given a web search query, retrieve relevant passages that answer the query
  Query:
  ```

## Why

- Embeddings are the only model work planned for our own machine so far, and TEI is made for that.
- Qwen found as much as bge-m3 with less than a third of its main memory. Both use the same GPU memory.
- bge-base-en-v1.5 is the lightest, but found the right runbook first less often, and two whole runbooks are longer than it can read.

## Consequences

- The model loads once, on the GPU, for both processes. When the server is down, nothing can be embedded: the worker has to try again later, and a search by meaning reports an error.
- The first start compiles code for the GPU and takes minutes. The guide covers this.
- Embeddings of two models cannot be compared. A new model or revision means embedding every document again. A new prefix changes only the questions, but the search results must be measured again.
- Our code depends on the format of the OpenAI API, not on TEI, so another server can take its place.
- Look at vLLM again if a chat model is to run on our own hardware. That choice comes with the AI agent work.
- Look at the model again when the larger set of test questions exists, or when documents in other languages are added.
