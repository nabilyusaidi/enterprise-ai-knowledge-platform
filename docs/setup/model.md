# Run the language model

The model explains the result of finished checks in a few short statements. Rules in code suggest the verdict, and the model cannot change it. The platform also works without a model: it then shows the checks and the verdict only.

This guide starts [vLLM](https://github.com/vllm-project/vllm) with `Qwen/Qwen3-8B-AWQ` on one computer with Docker and an NVIDIA RTX 3060 (12 GB).

**What was tried, and what was not:**

- **Tried:** the platform's side, against a small stand-in server that speaks the same API and has no model.
- **Not tried:** every step under [Start](#start), because there was no graphics card. This covers the real model, its speed, and whether it fits in 12 GB with these options. The names of the options and of the API come from the documentation and code of vLLM 0.36.0.

No page of the platform shows the text yet. Until that is built (#115), only the command under [Try the connection](#try-the-connection) uses the model.

## Before you start

- Docker must be able to use the GPU. `docker info` lists `nvidia` under "Runtimes".
- Stop other programs that use the GPU, such as the [embedding server](embeddings.md).
- Leave room on the disk for the image and the model. Their sizes were not measured.

## Start

1. Look up the exact version of the model, which is its newest commit:

   ```bash
   git ls-remote https://huggingface.co/Qwen/Qwen3-8B-AWQ HEAD
   ```

   Check that the [page of the model](https://huggingface.co/Qwen/Qwen3-8B-AWQ/commits/main) shows the same commit.

2. Set the name, the version and the address. Replace the text between the quotes with the 40 characters of step 1. Write them down: a later start must use the same version.

   ```bash
   export MODEL_NAME="Qwen/Qwen3-8B-AWQ"
   export MODEL_VERSION="the 40 characters"
   export MODEL_URL="http://127.0.0.1:8010"
   ```

3. Start the server in the same terminal:

   ```bash
   docker run --detach --name knowledge-model --gpus all --ipc=host \
     --publish 127.0.0.1:8010:8000 \
     --volume knowledge-model:/root/.cache/huggingface \
     --env VLLM_NO_USAGE_STATS=1 \
     vllm/vllm-openai:v0.36.0@sha256:690e6f539ad5745f0637f6eb0aff180733778e80c3a15fbed66952b131456aa2 \
     --model "$MODEL_NAME" \
     --revision "$MODEL_VERSION" \
     --tokenizer-revision "$MODEL_VERSION" \
     --served-model-name "$MODEL_NAME@$MODEL_VERSION" \
     --generation-config vllm \
     --max-model-len 20480 \
     --max-num-seqs 2 \
     --gpu-memory-utilization 0.85
   ```

4. Follow the first start, which downloads the model. It is ready when the log says "Application startup complete":

   ```bash
   docker logs --follow knowledge-model
   ```

What the options are for:

| Option | Reason |
| --- | --- |
| `127.0.0.1:8010` | Only this computer can reach the server, because it asks nobody for a login |
| `VLLM_NO_USAGE_STATS=1` | vLLM sends no usage numbers to its makers |
| `--served-model-name` | The name holds the version. A server that was started with another version then refuses our question |
| `--generation-config vllm` | The settings that come with the model do not change the answer |
| `--max-model-len 20480` | The question and the answer together, in tokens (pieces of words) |

If the start stops because of too little memory on the GPU, lower `--max-model-len` to 16384. Long results can then be refused, and the report says so.

Do not add `--enable-log-requests`, because the log can then hold text from alerts.

## Try the connection

From the main folder of the repository, in the terminal with the settings of step 2:

```bash
uv run python -m knowledge_platform.agent.try_model
```

It sends one invented sign-in, so no real alert. It shows what the model wrote and ends with "The connection works". If not, it says why there is no explanation.

## Settings

Without `MODEL_URL`, no model is used, and that is not an error. Nothing but the command above reads these settings yet. They are also not in `.env.example` or `compose.yaml`. That comes with the report.

| Variable | Meaning |
| --- | --- |
| `MODEL_URL` | Address of the server, without a path or a password. Only `http://127.0.0.1` and `http://[::1]` may be unencrypted. Every other address needs `https` |
| `MODEL_CERTIFICATE_AUTHORITY` | File with the certificate authority that made the certificate of the server. Needed for `https`. No other authority is trusted |
| `MODEL_NAME` | Name of the model, needed with an address. Example: `Qwen/Qwen3-8B-AWQ` |
| `MODEL_VERSION` | Full commit of the model, needed with an address. A branch such as `main` is refused, because it can change |
| `MODEL_MAX_INPUT_CHARACTERS` | Longest question, with the instructions. Default `30000`, from 1,000 to 400,000. A longer one is not sent, and never cut |
| `MODEL_MAX_ANSWER_TOKENS` | Longest answer in tokens. Default `1500`, from 100 to 8,000 |
| `MODEL_MAX_ANSWER_BYTES` | Most bytes read from the server. Default `100000`, from 1,000 to 1,000,000 |
| `MODEL_MAX_CALLS` | Most calls for one explanation. Default `2`, from 1 to 3. Only a fault that can pass is tried again |
| `MODEL_TIME_LIMIT_SECONDS` | Time for one explanation, with all its calls. Default `60`, from 5 to 300 |

The defaults are start values. The questions for the 16 building cases have 9,000 to 26,000 characters. How long an answer takes on this GPU is not known.

## A model on another computer

Not tried with vLLM. The server then needs a certificate, with `--ssl-certfile` and `--ssl-keyfile`, and `MODEL_CERTIFICATE_AUTHORITY` names the authority that made it. The platform sends no password or key to the server, so a firewall must let only the platform reach it.

## Change the model or its version

Stop the server, set the new name and version, and start it again. Explanations say which version they come from. The new model has to be read and judged again before it is used.

## Stop, or start over

`docker stop knowledge-model` frees the GPU, and `docker start knowledge-model` starts the same version again. To remove the server and the downloaded model:

```bash
docker rm --force knowledge-model
docker volume rm knowledge-model
```
