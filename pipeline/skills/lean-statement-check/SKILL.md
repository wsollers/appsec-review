---
name: lean-statement-check
description: Answer one question about a formal statement, harness, assumption, list of input limits or reported input by comparing it with its finding and the supplied source.
metadata:
  audience: runtime-worker
---

# Check One Statement, Harness or Assumption

`check` in the input summary holds one `question` and everything there is to answer it with. A proof or a test will be run later on the text you are checking. If that text says something other than the finding, or rests on something untrue, the later result will be about the wrong thing. Your answer decides whether the text may be used.

## What You Are Given

- `finding`: what was reported, in its own words, with its lines. It is null when the question is not about one finding.
- `formal_text` and `formal_context`: the exact statement or harness, and the definitions it uses.
- `reading`: the same statement in plain sentences, worked out from its parts. For a question about limits or about a reported input, the function in question and what calls it from outside the source. For a condition on callers, the functions that something outside the source calls.
- `conditions`: what the statement relies on. For an assumption, a state or a reported input, the one condition you are asked about. For limits, every limit that is listed. For an assumption's kind, first the condition you are asked about, then facts that you take as true.
- `excerpts`: source lines with their real line numbers.
- `omitted`: source that belongs here and was left out.
- Some checks also have `caller_question`, a second question about the callers. You answer it in `passes_on`.

## The Three Answers

- Answer `yes` when you compared each part named below and all of them hold.
- Answer `no` when one part does not hold and you can point at the line or the words that show it.
- Answer `cannot_tell` when the material does not settle it, and name what is missing.

Only `yes` lets the text be used, so give it only when you could defend each part from the material. Doubt you can name is `cannot_tell`. Do not answer `no` only because something is missing.

## Functions That `omitted` Names

`omitted` can start with lists of functions that did not fit. Code that is not shown proves nothing, and neither does the name of a function. The heading of a list says what it means for your answer.

- "NOT SHOWN, BUT THEY MAY CHANGE IT": each of these could get hold of what the condition speaks of, or it is not known that it cannot. One such function rules out `yes`.
- "NOT SHOWN, BUT THEY CAN CALL THE FUNCTION": each of these calls the function in question or gives it to other code, or, for a condition about every caller or about the whole program, leads to a call. One such function rules out `yes`.
- "NO SOURCE HERE, BUT THEY CALL THE FUNCTION DIRECTLY": the compiler made these, or they belong to a library or to code generated during the build, so nobody can show you what they pass on. If the condition is only about the functions that call the function in question directly, one such function rules out `yes`. If it is about every caller, or about the whole program, the code behind them is listed or shown as well, so judge by that code and take what stands between into account. One of which it says that it is not known what it passes on, or that not all of the text it was made from is shown, rules out `yes` here too. One that only makes or destroys global objects does not: ask what it passes on, as for any caller.
- "NOT SHOWN, BUT SHOWN CODE CALLS THEM": find the shown calls of these functions. One of them rules out `yes` if its result, or something it writes, is used to make the value or the memory that the question is about, or if you cannot tell. The list also has functions that shown code, or a caller, hands over by name, such as a callback. Such a function is called wherever the shown code calls what it was handed, under another name, and counts there in the same way.
- "NOT SHOWN, BUT THEY CALL ONE OF THE CALLERS": the condition is only about the functions that call the function in question directly, and these stand one step above them. They rule out `yes` only if a direct caller hands on a value that it was given itself, does not check it, and the condition depends on that value. If the direct callers make the condition true whatever they are given, this list is no obstacle. When the check has a `caller_question`, that is what it asks.

No list of callers has the calls that a library makes after the program gave it the function, such as a comparison for a sort or the start function of a thread. These entries say where that can happen. The names were found by reading the source, so an entry can also be a variable or a comment with the same name, and then it does not count.

- "THESE NAME THE FUNCTION WITHOUT CALLING IT, SO THEY MAY GIVE IT TO A LIBRARY THAT CALLS IT": look at each place and ask what the function will be called with. Count it as a caller. What the library passes on follows from what it is documented to do and from what it was given there. If you do not know that, the answer is `cannot_tell`.
- "NAMED OUTSIDE EVERY FUNCTION, SUCH AS IN A TABLE, SO CODE THAT READS THIS MAY GIVE IT TO A LIBRARY THAT CALLS IT": find the shown code that reads this table or variable, and judge it in the same way. If no such code is shown and the function can be called from there, the answer is `cannot_tell`.
- "No place was found that names": the address is in the compiled code, but not by that name in the source. Ask whether shown code gives a library an object through which it can call the function.

When a list rules out `yes`, the answer is `cannot_tell`, unless the shown code already proves a `no`. For the first two lists, and for the direct callers without source of which this is said above, this is also enforced: a `yes` is stored as `cannot_tell`. The same happens to a `yes` when there is a `caller_question` and `passes_on` is not `no`. A list that ends in "and N more" was cut off, and the functions without a name count just as much. A sentence that only gives a number of functions further down is no reason for `cannot_tell`.

For a fact about an object, `omitted` can also have two lists that a program worked out by following every pointer in the compiled code. Take them as complete: code that is on neither list, and that is not shown, is no reason for `cannot_tell`.

- "THE ONLY FUNCTIONS THAT CAN CHANGE IT": nothing else in these programs makes, changes or frees what the fact speaks of. The list says that a function may do so, not when, or that it breaks the fact. Some entries can be false alarms, because the program did not follow the order of the code. So look at the source of each one that is not a listed function of the fact. It is no obstacle if its source shows that it leaves the fact true, that it works on another object, or that it runs only while nothing needs the fact. If "part of it could not be followed", or it "has no source here", it may change the fact, unless something shown rules that out.
- "THE ONLY FUNCTIONS IN WHICH THE ORDER MATTERS": only these can start a listed function too early or too late, that is, before the fact is true or after it was ended. Look at the order of the calls in each of them, and in the functions it calls. If "code outside the build" can call a listed function, ask when it does.

The lists cover code outside the build only as far as it was given a pointer to the object. They leave out memory errors in other objects, which do not count for a fact anyway.

## When the Subject Is `lean_statement`

You are not asked whether the statement is true. A statement that is false, but that says exactly what the finding denies, gets `yes`. Compare these parts:

1. Place. The statement is about the function that contains the reported lines, or about a function that reaches them through the calls shown.
2. Failure. The failure the finding describes is one the statement rules out. Ruling out more than that is fine.
3. Inputs. Every input the finding describes is allowed by the statement: the values, sizes and states that its text gives, and those that the failure needs. Allowing more is fine. A limit that leaves out a case the finding describes is a `no`, and `reason` names that limit. An assumption, or a precondition that rests on one, can also limit something that the finding does not mention, such as the size of the output when the finding is about a length in the input. That is no reason for a `no` as long as the reported failure could still happen, the way the finding tells it, with inputs that meet the condition. Do not object that the function could fail in the same way in other calls: whether such calls exist is asked separately. There is one more exception. `reading` marks some assumptions with "THE FINDING DISPUTES IT." Whether the case that such an assumption leaves out can happen is asked separately. So if only marked assumptions, or preconditions that rest on them, leave the case out, that is no reason for a `no`: name them and go on to the next part. An assumption without the mark is a limit like any other. So is a limit written into the property itself, such as "if n is above 3", because no condition carries it. Such a limit is a `no` if it leaves out any call that the finding could be about, even if the finding does not mention what it limits.
4. Conditions. None of them simply assumes that the reported failure does not happen, such as "the access stays inside the buffer" or "the result fits". One that does is a `no`, with or without the mark. A condition on what is passed in, or on the state before the call, is not of that kind, even if the failure cannot happen once it holds. Whether each condition is true is asked separately, so do not judge that here.
5. Text. `formal_text` says what `reading` says, as far as the definitions given let you check. In a long statement, a condition can start with lines such as `let read1' := …`. They name reads of memory that the condition uses more than once. If there are several compiled versions, a later one can use a condition of an earlier one by its name, such as `Version0.Allowed7`. A note in `formal_text` names definitions that were left out. They are used nowhere in the statement, or they only tell Lean how to decide a condition, so their absence is no reason for a `no` or for `cannot_tell`.
6. Endings. `reading` says so when the statement also accepts that the function throws, or that the whole program stops. Such a statement rules out only what happens before that. If the finding could mean the exception or the stop itself, in any words, the answer is `no`. A crash, a failed assertion, a service that ends and requests that are no longer served are all ways to say it. For a stop, look at each function that `reading` names as ending the program. If the program can run on after such a stop, because the function jumps away or throws, or ends only its own thread, the answer is `no` too. A call that puts another program in place of this one, such as `execv`, does end it. Some of these functions can also return, for example after an error. That is not a reason for a `no`, unless `reading` says that they never return.
7. Gaps. `reading` lists what the statement does not check. If the reported failure is one of those things, the answer is `no`. Three are easy to miss: whether memory that is passed on was ever set, whether an object is released by the function that belongs to the one that made it, and what `malloc` and other functions named in a warning do to `errno`, if the finding depends on the code reading it after such a call. Data that the function uses in a condition or a calculation, or returns as a plain number, is not passed on in this sense: the statement does check that. For a small structure that the function returns in a register, `reading` names the members that may have no value. If the finding says that one of these is returned without a value, the answer is `no`. When the finding is about data that was never set, `reading` can warn that an outside function may change some bytes and that nothing says whether it reads them first. Decide that from the documentation of the function. If it reads any of these bytes before it sets them, the way `strcat` reads the text that it adds to, the statement misses a use of unset data, and the answer is `no`. If it only writes them, the warning is no reason for a `no`.

`every(i, n, C)` in a condition means that C holds for each i from 0 up to n - 1.

The build can contain several compiled versions of one function, for example when it is written in a header and each file that includes it compiles its own. `reading` then says which ones the statement covers, and `omitted` lists each version with its callers. The versions share their source lines, but they can call different functions or be compiled with different settings. Compare the parts above for each version that is covered. Then ask which versions the finding can be about. Use what it says about the caller, the program, the file or the settings. If all of those are versions that the statement does not cover, the answer is `no`. If the finding fits a covered version as well as one that is not, that alone is no reason for a `no`, because the gap is dealt with elsewhere.

When a finding is vague about one part, use the plainest meaning of its words and say which meaning you used.

## When There Is a `caller_question`

Then the condition is about the functions that call the function in question directly, and each of them has to make it true by itself, with one exception below. Nobody looks at your answer again when code further up changes or is added, so what calls the direct callers today does not count, even if it is shown or if nothing calls them yet. Go through every call of the function in question in every direct caller, and ask where each value comes from that the condition depends on. A caller did not decide such a value itself if it is one of its parameters, something a parameter points to, a member or global that the direct caller did not set itself, the result of a function that is not shown, or computed from any of these.

- `passes_on` is `yes` when a call uses such a value and no shown line on the way to it makes sure that the condition holds. One such call is enough. That the value looks harmless, or that a caller further up checks it, does not change this.
- `passes_on` is `no` when at every call the shown code makes the condition true whatever the direct caller was given: with a fixed value, with an object of its own and its real size, or with a check that every path to the call goes through. A value or a limit is fixed only if the shown code writes it out: a number, a macro that stands for one, an enumerator, a `sizeof`, a `constexpr`, or a `const` whose initial value is written as a number. A check against a member, a global, or a `const` whose initial value is computed only counts if it makes the condition true whatever value that has, or if the direct caller set it itself on every path to the check. So with a condition that needs at least 4 bytes, `if (n < 4) return;` counts and `if (n < min_size) return;` does not. A value that is only handed on, but that the condition does not speak of, does not matter.
- `passes_on` is `cannot_tell` when you cannot see where such a value comes from.

An entry of `omitted` can start with "READ EACH OF THESE AS PART OF EVERY FUNCTION THAT CALLS IT". The condition also records who calls these direct callers, so your answer does get looked at again when one of those functions changes or is added. Do not ask the question about a direct caller named there alone. Take each function that calls it, put the code of the direct caller in place of that call in your mind, and ask the question about the two together. If the function that calls it is named there too, go one more step up. A value that such a function sets itself for the call, or checks on every path to it, is then decided. A value that comes from further up is not. Neither is a member or a global that the direct caller reads and that neither of the two sets on every path to the call: that somebody else calls the direct caller says nothing about it.

Name the direct caller and the line in `reason`. When `passes_on` is not `no`, `answer` cannot be `yes`. When there is no `caller_question`, leave `passes_on` out.

## When the Subject Is `assumption`

The question takes one of four forms.

- Does the source make the condition true? Go through every place the condition covers. For a condition on callers, check each caller shown. One caller that can break it is a `no`. If `omitted` names functions that can call the function in question, or other source that could break the condition, the answer is `cannot_tell`.
  A line in `reading` can start with "Called from outside the source:" and name functions of this code. Whatever the line speaks of is one more caller of each of them, and nothing shown decides what it passes: it can be anything that the line does not rule out. If such a value can get from there to the function in question without a check that makes the condition true, the answer is `no`, even if every caller in the source keeps the condition. If the source on the way is not shown, it is `cannot_tell`.
  Conditions about memory, such as `readable(p, n)` and `writable(p, n)`, need care. In `lean_expr` they ask only that the bytes lie in the same allocation. You judge more strictly: the bytes have to lie in the array or object that the caller passes. A caller that passes `s->name` with a length above `sizeof s->name` breaks the condition, even if the bytes after it belong to the next member of the same struct. The same goes for one row of a table and for one element of an array. A caller that passes the address of a whole struct with the size of that struct keeps it.
- Is the condition about something outside the source? Library behavior, compiler behavior, the operating system and callers outside this code are outside. If the condition describes what this code itself does, it is a `no`. If something shown contradicts it, it is a `no`. You are not asked to prove that the outside party keeps its promise.
- Do the source and what it calls outside together make the condition true? This is asked about a function of this code that wraps an outside call. Read the function's body line by line. Take the documented behavior of the outside call as given, and check that everything the function adds before and after the call fits the condition. What the function returns or changes when the outside call fails has to fit too.
- Is a fact about an object kept by the listed functions alone? `reading` lists the functions that make it true, keep it and end it. Whether each of those really does that is proved separately, so do not judge it. Look for everything else: another function that writes to what the fact speaks of, code that creates, copies or moves the object some other way, and a function that needs the fact but starts after an ending function and before the fact is true again. Any of these is a `no`. The fact is only needed when such a function starts. So a listed function may call an ending function, go on using the object and make the fact true again before it returns, as long as no function that needs the fact starts in between. A private member can be written only by the members and friends of its class, so when all of those are listed, other code cannot write it directly. It still could through a pointer or a reference to it, so this does not make up for a list of functions that are not shown and may change it. The list "THE ONLY FUNCTIONS THAT CAN CHANGE IT" does settle this, because it includes changes through pointers. The listed functions can come from several parts of the code that were modeled separately, and `reading` names them all. If a function has its own words for the fact, they must say the same thing about the same object at the moment that function ends.
  Memory errors count only inside this object. Everything done through a pointer or reference that is meant to lead to the object, or to a part of it, counts, even if the access runs past one member into another member of the same object. A write that gets to the object only because an access leaves a different object, or because it goes through a pointer to freed memory or one that never pointed to anything, does not count. That is a defect of its own, and it is reported separately. It is no reason for `no` and none for `cannot_tell`. That the listed functions have no such errors is proved separately.

Every form has one more check: `statement` and the formal text must leave out the same cases. Proofs use only the formal text, which is `lean_expr`, or `reading` if it is given. Some statements hold only for certain calls or states of the program, and say so in words: "as long as nobody is logged in", "this covers calls before the server starts". If the formal text has no such limit, it claims the condition for the left-out cases too. The answer is then `no`, even if `statement` is true as it is worded, and `reason` names the limit. This applies to every kind of assumption. There are three exceptions: the source shown proves that the left-out case cannot occur in this program, a condition in `conditions` states the limit in its `lean_expr`, or `reading` names the limit in a line of its own, as described next. A sentence that explains the condition, says who keeps it, or says what is left open does not limit it. For exceptions and `errno`, follow the paragraphs below. If `lean_expr` is null, the condition is used as it is worded and this check does not apply.

A line in `reading` can start with "The description takes this for granted" and say what decides whether it holds: a search of every program, or a question of its own. Judge everything else as if that line is true. A case that it rules out is no reason for `no`, here or in the paragraphs below, even if neither `statement` nor the formal text mentions it. Do not check whether the line holds in this program, because that is decided elsewhere. The line covers only what it says. A line about one function does not cover another function that does the same, and a limit that stands only in `statement` is still a `no`.

For a condition about other threads or signal handlers, `omitted` can have entries that a program worked out from the compiled code of whole programs. The first one starts with `THREADS AND SIGNAL HANDLERS` and says what these entries take for granted and what they do not know. The others name every thread and handler, the ways each can get to the function, and every write by others that could be to memory the function uses. Within what the first entry says, take them as correct and complete. Code that they cover does not have to be shown.

- `NO WRITE BY OTHERS`: the answer is `yes` for the programs it names, unless something shown contradicts it or an entry that starts with `NOT KNOWN ABOUT OTHER THREADS` could hide such a write. An object that only the function's own thread can get to needs no lock.
- `WRITE BY OTHERS`: each write that such an entry lists counts until the source shows that it cannot happen while the function runs, or that it is to other memory. Good reasons are that both sides hold the same lock the whole time, that the other thread has always ended or not started yet, that a check lets only one thread get there, or that every thread has its own object where the entry has one name for all of them. Give the reason for each write, with the line that shows it. If one write can happen while the function runs, the answer is `no`. If the source that would decide it is not shown, it is `cannot_tell`. Do not call a write impossible only because it looks unlikely.

If no entry starts with `THREADS AND SIGNAL HANDLERS`, `omitted` says how this code was searched for threads and handlers and what was found. Decide for each one found whether it can run at the same time as the function, and whether it changes memory the function uses. One that can do both is a `no`. A thread that has always ended before the function starts does not count, and neither does anything in a different program with its own `main`. The search covered every function that could be compiled, so one that it did not find starts no thread and installs no handler. That its body is not shown is no reason for `cannot_tell`. Libraries were judged by function names only, so if something shown calls a library function that you know runs this code in another thread, count that thread too. A file that `omitted` says could not be compiled was not searched.

If `reading` is given, it is what the condition's `lean_expr` says about an outside function, and it is what the statement uses. Judge that text, not only the words in `statement`. Answer `no` if it promises something that the function's documentation does not, such as a narrower result, less changed memory, or a return where the function can end the program or be left in another way. Waiting is different: that a function may wait forever, such as `read` or taking a lock, is no reason for `no`. The text only says what is true once the call has returned, and failures about calls that never end are decided elsewhere. Four promises are easy to get wrong:

- That the function releases an object. It must release exactly that object, every time it is called, and nothing else.
- That an object did not exist before the call. A function that returns the same pointer each time, such as one that hands out a static buffer, does not do that.
- That the function does not throw. A text that begins with `returns` or `returns or ends` promises this, even if it never mentions exceptions. So ask whether the documented function can throw in a call that the text covers. Lack of memory counts, and so does an exception from a function that it is given to call. If it can, and neither `statement` nor `reading` says so, the answer is `no`, and `reason` names the exception. It is enough if a condition of the text rules those calls out, or if the text says that it leaves them out because the exception ends the program. Whether that is so in this program is checked elsewhere.
- That the function never returns. A text that begins with `throws` promises that every call it covers throws an exception. No code after such a call counts, so an error there goes unnoticed if the function can return after all. Answer `no` if the documentation lets the function return, or end the program, in a call that the text covers. A declaration as `noreturn` alone is not enough, because the function could also end the program.

Every call of an outside function may change `errno`, unless `reading` says that `errno` is the same after the call. So it is no reason for `no` that `statement` does not mention `errno`, or that `reading` says the call changes no memory. It is also no promise that `errno` keeps its value. If `reading` says both that the call may change `errno` and that its bytes are the same after the call, the second sentence limits the first: `errno` keeps its value, and the documentation has to promise that.

For a function of a library, `reading` can also say that the call does not change the program's own variables. Answer `no` if the documentation lets the function change one of them some other way than `reading` allows: through a callback that was registered earlier or sits inside a structure, or through a pointer into a variable that it kept or gets inside a structure. For a function of the project, `reading` lists the variables that its compiled code cannot write. That list was computed, so there is nothing to judge.

A condition that no shown code depends on can still be a fair description of something outside. That alone is not a reason for `no` or `cannot_tell`.

## When the Subject Is `assumption_kind`

Two kinds of conditions are treated differently. One that somebody outside the checked functions sees to is settled by reading the source. One that is true because of what the program stored earlier has to be proved. You decide which kind the first condition is. You are not asked whether it is true.

Judge `lean_expr` when it is given, because that is what gets used. The words around it may call something a duty of the caller when the expression speaks about stored values. Take the expression apart. For each part, ask what puts it in place for the call that relies on it.

These are the guarantor's own doing:

- the values of the arguments, and how they relate to each other. How the caller came by a value it passes does not matter, even if it reads the value from a field or a global variable;
- the memory an argument points to: that it is there, large enough, aligned, alive and apart from other memory;
- the contents of data that is made ready for this one call, such as a text that was received, copied or terminated and is now passed on, or a variable or struct that the calling function sets itself before it passes the address. It does not matter that the caller used another function or a static buffer for that;
- that an object exists as memory before its functions run and until they end;
- the order of calls, when the condition says nothing about what the earlier call left behind;
- a limit of the operating system, the compiler or the way the program is built and started.

These are stored earlier, and one such part makes the answer `no`. A part belongs here only if the condition itself speaks about the stored value:

- what a constructor or another function put into an object that a later call works on: that a field is initialized, stays below a bound, fits another field, or still holds the pointer it was given. In C such an object is an ordinary argument, for example a struct that one function sets up and others use;
- what an earlier call put into a global variable, a table or a cache that a later call reads.

The other conditions are facts that you take as true. A part that follows from them is settled and does not make the answer `no`. That an expression mentions the object is not enough for a `no` either: a condition that the passed text does not overlap the object is about the text.

## When the Subject Is `reported_input`

A statement leaves out something the finding describes, because its contract has a condition that says it never happens. If that is right, the finding is a false alarm. If it is wrong, a real defect gets thrown away. You decide whether the material shows that it never happens.

The words of the condition are not evidence, because they are what the finding disputes. They may even contain an argument for why the input never arrives. Check each step of that argument in the source, and give it no weight where the source does not show it.

1. Work out which inputs, states or answers the finding describes, and which of those the condition leaves out. `reading` shows how the statement uses the condition; what that leaves out counts too. If the finding does not say which values it means, take every value that is left out.
2. If the finding names a path, a caller, a message or a file, follow that first. If the source has that path and nothing on it stops the input, the answer is `no`, whatever the other paths do. If the source does not have it, say so and go on.
3. Follow every other path from where the value enters the program to the function. Start at `main` and at what `reading` says calls in from outside. A value from a network, a file, a user, the command line or the environment can be anything its type can hold. For a condition about what an object holds, the paths are all the ways to change it.
4. On each path, find the line that stops such a value or changes it into an allowed one. A check counts only if it runs before the call on that path, tests the same value that is passed on, and covers all that is left out, also after conversions between signed and unsigned or wide and narrow types.

Answer `yes` only if every path has such a line, and name the lines. Answer `no` if one path has none. Answer `cannot_tell` if `omitted` names a function that calls towards the checked function or that sets one of these values, if a call goes through a pointer and its targets are not shown, or if you cannot tell what is left out. What the checked function does with the input once it is there does not matter. Neither does whether the input would do harm.

For a condition about a library or the operating system, the question asks about documentation instead. `source_refs` can name it. Answer `yes` only if that documentation promises the condition for calls like the ones shown, on the system the program is built for. Answer `no` if the documentation allows what the finding describes, even if it is rare, or if only the behavior of one implementation rules it out. Answer `cannot_tell` if you do not know what the documentation says.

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

## When the Subject Is `outside_answer`

A test replaced a function outside this program with a stand-in that gave one fixed answer. `reading` lists the function, its arguments, the answer, and what the stand-in wrote to memory. Decide from the function's documentation whether the real function can give exactly that when it is called with those arguments. It does not have to be likely. Check that the result fits what was written, for example that a length matches the bytes, and that an error is one the function can report. If the documentation leaves it open, answer `cannot_tell`.

## The Reason

Write `reason` before you settle on `answer`. Say what you compared and what you found, in a few short sentences. Point at source as `path:line`. For `cannot_tell`, name the missing piece. Quote no more than you need.

## Examples

```json
{"schema":"appsec-review/statement-check-answer/1","reason":"The finding reports a read past the end of the buffer at src/packet.cpp:41 when length is larger than the buffer. The statement covers the function holding line 41 and rules out reads outside an object. But it claims this only if the buffer has at least 16 bytes. That limit is part of the property, and the finding describes shorter buffers, so the reported case is left out.","answer":"no"}
```

```json
{"schema":"appsec-review/statement-check-answer/1","reason":"The condition says every caller passes a non-null pointer. The two callers shown, src/server.cpp:88 and src/server.cpp:131, both pass the address of a local object. A third caller is listed as left out, and it could pass null.","answer":"cannot_tell"}
```

```json
{"schema":"appsec-review/statement-check-answer/1","reason":"The condition says size is at most the number of bytes at data. The only direct caller, src/server.cpp:140, passes both of its own parameters on unchanged, and no line before that compares them with anything. What calls it is not shown.","passes_on":"yes","answer":"cannot_tell"}
```

```json
{"schema":"appsec-review/statement-check-answer/1","reason":"The condition describes what the C library's memcpy does with regions that do not overlap. That is library behavior and its definition is not in this source. The call at src/packet.cpp:52 copies between two separate objects, so nothing shown contradicts it.","answer":"yes"}
```

```json
{"schema":"appsec-review/statement-check-answer/1","reason":"The finding describes a length above 512, and the condition leaves those out. src/server.cpp:88 passes a length that src/server.cpp:80 has limited to 512. src/replay.cpp:41 passes the length it read from the file at src/replay.cpp:37, and no line between them limits it.","answer":"no"}
```
