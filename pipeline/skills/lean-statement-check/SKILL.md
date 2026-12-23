---
name: lean-statement-check
description: Answer whether one formal statement, harness, assumption or list of input limits matches its finding and the supplied source.
metadata:
  audience: runtime-worker
---

# Check One Statement, Harness or Assumption

`check` in the input summary holds one `question` and everything there is to answer it with. A proof or a test will be run later on the text you are checking. If that text says something other than the finding, or rests on something untrue, the later result will be about the wrong thing. Your answer decides whether the text may be used.

## What You Are Given

- `finding`: what was reported, in its own words, with its lines. It is null when the question is not about one finding.
- `formal_text` and `formal_context`: the exact statement or harness, and the definitions it uses.
- `reading`: the same statement in plain sentences, worked out from its parts. For a question about limits, the call in question and what calls it from outside the source.
- `conditions`: what the statement relies on. For an assumption or a state, the one condition you are asked about. For limits, every limit that is listed.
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

The question takes one of three forms.

- Does the source make the condition true? Go through every place the condition covers. For a condition on callers, check each caller shown. One caller that can break it is a `no`. If `omitted` names a caller, or other source that could break the condition, the answer is `cannot_tell`.
- Is the condition about something outside the source? Library behavior, compiler behavior, the operating system and callers outside this code are outside. If the condition describes what this code itself does, it is a `no`. If something shown contradicts it, it is a `no`. You are not asked to prove that the outside party keeps its promise.
- Do the source and what it calls outside together make the condition true? This is asked about a function of this code that wraps an outside call. Read the function's body line by line. Take the documented behavior of the outside call as given, and check that everything the function adds before and after the call fits the condition. What the function returns or changes when the outside call fails has to fit too.

For a condition about other threads or signal handlers, `omitted` says how this code was searched for them and what was found. Decide for each one found whether it can run at the same time as the function, and whether it changes memory the function uses. One that can do both is a `no`. A thread that has always ended before the function starts does not count, and neither does anything in a different program with its own `main`. The search covered every function that could be compiled, so one that it did not find starts no thread and installs no handler. That its body is not shown is no reason for `cannot_tell`. Libraries were judged by function names only, so if something shown calls a library function that you know runs this code in another thread, count that thread too. A file that `omitted` says could not be compiled was not searched.

If `reading` is given, it is what the condition's `lean_expr` says about an outside function, and it is what the statement uses. Judge that text, not only the words in `statement`. Answer `no` if it promises something that the function's documentation does not, such as a narrower result, less changed memory, or a return where the function can fail to return.

A condition that no shown code depends on can still be a fair description of something outside. That alone is not a reason for `no` or `cannot_tell`.

## When the Subject Is `input_limits` or `harness_limits`

A search will pick any call that the listed limits allow, run it, and report a failure as real. A failure only counts when the program can really make that call. So the list must rule out every call the program can never make.

You are not asked whether the listed limits are enough for the call to be safe, or whether the function needs them. A list that is looser than what the program does is a `no`, even when the function checks its own arguments, and even when the missing limit has nothing to do with a failure.

Follow each path from `main`, or from what `reading` says calls it from outside, down to the call. Before you look at the list, work out from those paths:

- for each argument, the values it can have, including fixed sizes, null, the longest length, and which bytes a buffer can hold because of how it was filled;
- for the object and global data, the values they can have at that point, such as a size set by a constructor;
- the configuration values that are possible;
- the calls that always happen first, or that must have succeeded.

Then ask whether the list allows anything else. If every path rules out a value or a state and the list allows it, answer `no` and point at the line that rules it out. A limit that only some paths have is not missing. A listed limit that says the same in other words counts, and so does a listed limit that is stricter. If a path is not shown, or `omitted` names a function that calls towards this call or that sets one of these values, answer `cannot_tell`. Other omitted source does not matter.

## When the Subject Is `harness`, `harness_condition` or `harness_setup`

For `harness`, compare place, failure and inputs as for a statement. The harness must call the real function, start from inputs the finding describes, and check for the reported failure. When the question is about a test that fails, one well-chosen input is enough: ask only whether that failure would be the reported one, at the reported place.

For `harness_condition`, decide whether the one limit, assumption or state holds in every case the source allows. One that leaves out a case the finding describes is a `no`.

For `harness_setup`, the test puts the program in one state before the call. Decide whether the program can get into that state by running its own code. It does not have to be the usual state. A state that the constructors, setters or checks shown rule out is a `no`.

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
