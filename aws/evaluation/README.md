# Natural Language Calculator Evaluation Suite

This directory contains the versioned evaluation dataset and live comparison runner for comparing Flow A (tool-assisted calculation with deterministic `calculator_core`) and Flow B (foundation model reasoning with Amazon Nova 2 Lite).

## Files

- `dataset.json`: Versioned benchmark dataset consisting of 181 curated evaluation rows across all four basic operations, English and Spanish natural language sentences, word-form numbers, comma-decimal hints, and content filter safety test cases.
- `verify_dataset.py`: Conformance verification script asserting dataset coverage, required JSON schema fields, and operation distributions.
- `runner.py`: Benchmark runner measuring execution accuracy, refusal rates, and latency percentiles (p50, p90, p95).
- `results/`: Output directory for generated Markdown comparison reports and JSON execution details (git-ignored).

## Running the Benchmark

Modes: `--mode reduced` (default: the first row of each category, 1 repetition, both flows) and `--mode full`
(every row, 4 repetitions; run it only when explicitly decided).

| Mode | API requests | Model calls (at most) |
|---|---|---|
| `reduced` | 40 (20 rows, 2 flows) | 60 |
| `full` | 1448 (181 rows, 4 repetitions, 2 flows) | 2172 |

A successful request makes two model calls and one tool call in Flow A, and one model call in Flow B. Refused
rows make fewer calls, so the real number is lower: the 111 rows that expect a result account for 1332 model calls
of a full run.

A full run exceeds the default per-user daily quota (100 requests per UTC day), so the requests beyond it are
throttled and scored as failures. Raise the quota of the environment before a full live run.

### How the Flow B result is read

Flow B returns only free text, so the runner reads the result from `answer`:

- It takes the number right after a result marker (`is`, `equals`, `=`, `es`, `son`, `da`...), or the answer when it
  is only a number. Operands repeated in the wording are ignored.
- English answers use comma thousands and a dot decimal. Spanish answers may also use dot thousands and a comma
  decimal; a token with two different readings, such as `1.200`, is not guessed.
- With no readable number, or two different ones, the result counts as wrong and is reported under
  "Unreadable Results".

The rule is strict: a correct answer worded in another way (number words, a sign written as a word, the result before
the marker) is also counted as unreadable. Check those answers before drawing conclusions about the model.

### 1. Dry Run & Cost Estimation
```bash
python aws/evaluation/runner.py --dry-run
```

### 2. Offline simulation
Runs against the in-memory double, with no cloud spend:
```bash
python aws/evaluation/runner.py --mode reduced
```

### 3. Live API benchmark
Reads `EVAL_ENDPOINT` (https URL of `/calculate`) and `EVAL_ID_TOKEN` from the local `.env` file, prints the
estimate, warns when the nightly NAT window is active, and asks for confirmation before sending anything:
```bash
python aws/evaluation/runner.py --live --mode reduced
```
Reports are written only to `aws/evaluation/results/` (git-ignored) and hold no tokens, URLs or e-mail addresses.

## Cost Model (Amazon Nova 2 Lite)
- Input tokens: \$0.06 per 1,000,000 tokens
- Output tokens: \$0.24 per 1,000,000 tokens
- The estimate assumes 60 input and 40 output tokens per model call. It leaves out system prompt and guardrail
  charges, so treat it as a lower planning figure.
- Estimate for a full run (181 rows, 4 repetitions, 2172 calls): about \$0.03 USD.
