---
phase: 01-api-parity
plan: 25
completed: 2026-12-24
description: "Bedrock Runtime stub: Converse, InvokeModel, streaming, CountTokens, ApplyGuardrail"
type: Summary
about: "laws"
---

# Phase 1 Plan 25: bedrock_runtime — stub backend — Summary

## What Was Built

| File | Purpose |
|---|---|
| `src/protocol/event_stream.rs` | Table-free CRC32 (IEEE) and `encode(headers, payload)` for `application/vnd.amazon.eventstream`; test-only decoder asserting prelude and message CRCs; 4 tests (known vector `cbf43926`, round trip, concatenation, corrupt payload refused) |
| `src/services/bedrock_runtime.rs` | New service: one catch-all POST route per prefix (`/model/{*rest}`, `/guardrail/{*rest}`) splitting the operation from the right; Converse / ConverseStream stub answers + message and tool validators; InvokeModel Anthropic vs generic shapes with token headers; InvokeModelWithResponseStream 501; CountTokens port of floci's estimator; ApplyGuardrail path/body shape validation; 10 tests |
| `src/protocol/mod.rs` | `pub mod event_stream;` |
| `src/services/mod.rs` | `pub mod bedrock_runtime;` |
| `src/main.rs` | `bedrock_runtime_router` merged at root (no state; no collision with `bedrock.rs` paths) |
| `.paul/runs/smoke_bedrockruntime.ps1` | 45 live checks: percent-encoded ARN Converse, validation errors, live ConverseStream frame/CRC decode, InvokeModel shapes + headers, 501 stream, CountTokens, ApplyGuardrail paths/bodies |

## Acceptance Criteria

| AC | Result | Evidence |
|---|---|---|
| AC-1 Converse | PASS | `bedrock_runtime::tests::converse_returns_the_stub_text_and_usage`; smoke Converse with percent-encoded inference-profile ARN → 200, text `laws stub response for model=arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-5-sonnet-20241022-v2:0`, role assistant, stopReason end_turn, usage 10/12/22, latencyMs 1 |
| AC-2 Validation | PASS | `converse_validates_model_messages_and_body`, `converse_enforces_tool_config_and_history`; smoke empty messages → 400 `ValidationException` "messages is required and must be a non-empty array."; duplicate tool name → "The tool lookup is already defined at toolConfig.tools.1."; bad tool name pattern; tool blocks without toolConfig; toolResult history mismatch; malformed JSON body |
| AC-3 Stream | PASS | `converse_stream_frames_decode_with_valid_crcs`; smoke ConverseStream (live bytes via curl) decoded with both CRCs valid in order messageStart, contentBlockDelta ×3, contentBlockStop, messageStop, metadata; delta text joins to `laws stub response for model=<arn>`; metadata usage 10/12/22 latency 1; content-type `application/vnd.amazon.eventstream` |
| AC-4 InvokeModel shapes | PASS | `invoke_model_shapes_depend_on_model_family`; smoke `anthropic.claude-3-sonnet-20240229-v1:0` → `id msg_stub`, `type message`, `role assistant`, text, `model`, `stop_reason end_turn`, `usage.input_tokens 10/output_tokens 12`; `meta.llama3-8b-instruct-v1:0` → `outputs:[{"text":"laws stub response"}]`; both with `x-amzn-bedrock-{input,output}-token-count`, cache read/write 0 and `x-amzn-bedrock-invocation-latency: 1` |
| AC-5 Unsupported stream | PASS | `invoke_with_response_stream_is_unsupported`; smoke → 501 `UnsupportedOperationException` "InvokeModelWithResponseStream is not supported by laws yet. Use InvokeModel or Converse instead." |

Verification: `cargo test --bin laws event_stream::` 4 passed; `cargo test --bin laws bedrock_runtime::`
10 passed; full `cargo test --bin laws` 326 passed, 0 failed (`.paul/runs/full25.txt`); `cargo build`
zero warnings. Smoke script: 45 PASS + `ALL PASS` (`.paul/runs/smoke25.txt`).

## Must Not Break

Check `cargo test --bin laws bedrock_runtime::tests::converse_stream_frames_decode_with_valid_crcs`
(stream frames decode with valid CRCs). Red (`01-25-mnb-red.txt`): in the throwaway tree
`/tmp/laws-red18`, changed `let message_crc = crc32(&message);` to `crc32(&message[12..]);` (message
CRC without the prelude) — FAILED with `message CRC mismatch at offset 0`, exit 101. Green
(`01-25-mnb.txt`): 1 passed.

## Deviations

- The stub text says `laws stub response for model={modelId}` (plan fact: floci says "Floci"),
  and a streaming fragment is `laws stub response`.
- laws stores no guardrails (`src/services/bedrock.rs` has no guardrail resources), so every
  well-formed ApplyGuardrail answers 400 `ValidationException` "The guardrail identifier or version
  provided in the request does not exist." after the path and body shape checks. ConverseGuardrail
  evaluation is not ported; the plan's scope note limits guardrail work to floci's stub anyway.
- InvokeModel ignores the request body and returns the stub shape; InvokeModelWithResponseStream
  validates the model id and then always answers 501 (no CLI backend, no proxy).
- ApplyGuardrail shape validation ports the main required/enum/union/length rules and Smithy
  violation wording; nested list-item paths and every minor blob rule are simplified.
- Keyless/absent legacy floci parser quirks (Jackson node-type wording) differ in the malformed
  JSON message suffix; the `Malformed request body: ` prefix matches.
- Judge rounds: not configured (`judge_rounds` not set in `.paul/config.md`) — unreviewed.

## Reflect and RSI

- reflect: skipped (reflect: none)
- instruction edits proposed: none
- rsi: skipped (reflect: none)
