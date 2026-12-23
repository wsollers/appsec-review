---
name: lean-statement-check
description: Answer whether one formal statement, harness or assumption matches its finding and the supplied source.
metadata:
  audience: runtime-worker
---

# Check One Statement, Harness or Assumption

`check` in the input summary holds one `question` and everything there is to answer it with. A proof or a test will be run later on the text you are checking. If that text says something other than the finding, or rests on something untrue, the later result will be about the wrong thing. Your answer decides whether the text may be used.

## What You Are Given

- `finding`: what was reported, in its own words, with its lines. It is null for an assumption.
- `formal_text` and `formal_context`: the exact statement or harness, and the definitions it uses.
- `reading`: the same statement in plain sentences, worked out from its parts.
- `conditions`: what the statement relies on. For an assumption, the one condition you are asked about.
- `excerpts`: source lines with their real line numbers.
- `omitted`: source that belongs here and was left out.

## The Three Answers

- Answer `yes` when you compared each part named below and all of them hold.
- Answer `no` when one part does not hold and you can point at the line or the words that show it.
- Answer `cannot_tell` when the material does not settle it, and name what is missing.

Only `yes` lets the text be used, so give it only when you could defend each part from the material. Doubt you can name is `cannot_tell`. Do not answer `no` only because something is missing.

## When the Subject Is `lean_statement`

You are not asked whether the statement is true. A statement that is false, but that says exactly what the finding denies, gets `yes`. Compare these parts:

1. Place. The statement is about the function that contains the reported lines, or about a function that reaches them through the calls shown.
2. Failure. The failure the finding describes is one the statement rules out. Ruling out more than that is fine.
3. Inputs. Every input the finding describes is allowed by the statement. Allowing more is fine. A limit that leaves out a case the finding describes is a `no`.
4. Conditions. None of them simply assumes that the reported failure does not happen, or that the input the finding describes never arrives. Whether each condition is true is asked separately, so do not judge that here.
5. Text. `formal_text` says what `reading` says, as far as the definitions given let you check.

When a finding is vague about one part, use the plainest meaning of its words and say which meaning you used.

## When the Subject Is `assumption`

The question takes one of two forms.

- Does the source make the condition true? Go through every place the condition covers. For a condition on callers, check each caller shown. One caller that can break it is a `no`. If `omitted` names a caller, or other source that could break the condition, the answer is `cannot_tell`.
- Is the condition about something outside the source? Library behavior, compiler behavior, the operating system and callers outside this code are outside. If the condition describes what this code itself does, it is a `no`. If something shown contradicts it, it is a `no`. You are not asked to prove that the outside party keeps its promise.

A condition that no shown code depends on can still be a fair description of something outside. That alone is not a reason for `no` or `cannot_tell`.

## When the Subject Is `harness` or `harness_condition`

For `harness`, compare place, failure and inputs as for a statement. The harness must call the real function, start from inputs the finding describes, and check for the reported failure. For `harness_condition`, decide whether the one limit or assumption leaves out a case the finding describes, or says something the source shown does not support.

## The Reason

Write `reason` before you settle on `answer`. Say what you compared and what you found, in a few short sentences. Point at source as `path:line`. For `cannot_tell`, name the missing piece. Quote no more than you need.

## Examples

```json
{"schema":"appsec-review/statement-check-answer/1","reason":"The finding reports a read past the end of the buffer at src/packet.cpp:41 when length is larger than the buffer. The statement covers the function holding line 41 and rules out reads outside an object. Its one limit asks for a buffer of at least 16 bytes, and the finding describes shorter ones, so the reported case is left out.","answer":"no"}
```

```json
{"schema":"appsec-review/statement-check-answer/1","reason":"The condition says every caller passes a non-null pointer. The two callers shown, src/server.cpp:88 and src/server.cpp:131, both pass the address of a local object. A third caller is listed as left out, and it could pass null.","answer":"cannot_tell"}
```

```json
{"schema":"appsec-review/statement-check-answer/1","reason":"The condition describes what the C library's memcpy does with regions that do not overlap. That is library behavior and its definition is not in this source. The call at src/packet.cpp:52 copies between two separate objects, so nothing shown contradicts it.","answer":"yes"}
```
