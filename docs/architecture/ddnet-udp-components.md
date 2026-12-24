---
title: "DDNet UDP stack: components and contracts"
kind: "architecture"
subsystem: "scanners and evidence collection"
status: "current"
jobs: []
last reconciled: "b51de8986cdc5ed32eeb07844c7783b3a50b2c88"
---
# DDNet UDP stack: components and contracts

The UDP stack of [DDNet](https://github.com/ddnet/ddnet) 20.2.1 is split into nine components. Each gets
one contract. It lists the component's functions, what each function needs to be true when it is called, and
what the component takes for granted about its callers, the operating system, libraries and the build. Lean
models of the functions are generated from the compiled code. Together they show whether a reported issue can
happen, as long as the contract holds.

Agents write the contracts, and no person has approved them. A separate agent checks each assumption against
the source it names. When that source changes, the assumption has to be checked again.

| File | What it holds |
|---|---|
| [`udp-components.toml`](../../data/lean/ddnet/udp-components.toml) | The hand-written part that all components share: build options, functions outside the UDP code, named conditions |
| [`udp/`](../../data/lean/ddnet/udp) | The hand-written part of each component: entries, assumptions, conditions |
| [`udp-build-20.2.1.json`](../../data/lean/ddnet/udp-build-20.2.1.json) | Every compiled file with its exact command and hashes |
| [`udp-functions-20.2.1.json`](../../data/lean/ddnet/udp-functions-20.2.1.json) | Every function: whether it has a model Lean accepts, or what prevents one |
| `data/lean/components/ddnet-udp-<component>-20.2.1.json` | The generated contracts |

## What is covered

The scope is every function defined in the files of `src/engine/shared` whose names start with `network`,
`packer`, `compression`, `huffman`, `snapshot`, `protocol`, `uuid_manager` or `ringbuffer`, at commit
`176fc2f9ab85ace703c6ec10da0249b01995ba94`.

The build is the dedicated server, the game client and 20 tools on 64-bit Linux, compiled by clang 18 with
DDNet's `RelWithDebInfo` options. `dbg_assert` and the libstdc++ checks are active in it. `-O0` replaces
`-O2`, because a model describes the code before optimization. This also switches off `_FORTIFY_SOURCE`: where
the released build stops at a write past the end of an object, a model reports the write.

Every C and C++ file of these programs is compiled, so the list of callers of a function is complete, with two
exceptions:

- The tool `map_render` is left out. It needs EGL, which is switched off here, and would compile client files a
  second time with other options. None of its own 17 files refers to a function of the UDP code. The files it
  shares with other programs are compiled.
- The Rust code is not compiled. Its bindings reach only `IConsole` and `dbg_assert_imp`.

### Facts about callers

A finding is about the code, not about one program. So a fact about the callers of a function has to hold in
every program that contains the function:

- Each caller in the server, the client and the tools is checked. `udp_model.py list` marks those that the
  server never runs.
- A fact that one of them breaks is weakened to what holds for all, or dropped. It is never limited to some
  callers to keep a proof possible. A statement that can no longer be proved is a valid result.
- A contract names the programs whose callers were checked. `every_program = true` in the component's file
  says that this was done for all of them. A contract without it says "Dedicated server only" in its
  exclusions, and its facts must not be used for the other programs.

## Components in modeling order

Smaller components that others use come first. `client`, `console` and `client-buffers` are last because no
other component uses them.

| | Component | Files | Functions | With a model | Contract |
|---|---|---|---|---|---|
| 1 | `codec`: variable-length integers, packer and unpacker | `compression`, `packer` | 23 | 23 | [published](../../data/lean/components/ddnet-udp-codec-20.2.1.json) |
| 2 | `packet`: packet and chunk headers, Huffman coding, tokens of connectionless packets, 0.7 control messages | `network.cpp` without `CPacketChunkUnpacker`, `huffman`, `protocolglue`, part of `network.h` | 45 | 45 | [published](../../data/lean/components/ddnet-udp-packet-20.2.1.json) |
| 3 | `message-id`: numbers and UUIDs of messages | `uuid_manager`, `protocol_ex` | 25 | 25 | [published](../../data/lean/components/ddnet-udp-message-id-20.2.1.json) |
| 4 | `snapshot`: game state snapshots and the differences between them | `snapshot` | 58 | 58 | [published](../../data/lean/components/ddnet-udp-snapshot-20.2.1.json) |
| 5 | `connection`: one peer's connection, the chunks of its packets, resending, ring buffer | `network_conn`, `ringbuffer`, `CPacketChunkUnpacker` | 83 | 83 | [published](../../data/lean/components/ddnet-udp-connection-20.2.1.json) |
| 6 | `server`: the server socket and its connections | `network_server` | 41 | 41 | not yet (T2c) |
| 7 | `client`: the client socket and STUN | `network_client`, `network_stun` | 37 | 37 | [published](../../data/lean/components/ddnet-udp-client-20.2.1.json) |
| 8 | `console`: the TCP remote console | `network_console`, `network_console_conn` | 24 | 24 | [published](../../data/lean/components/ddnet-udp-console-20.2.1.json) |
| 9 | `client-buffers`: the copies of the ring buffer template that the client's console, chat and graphs use | part of `ringbuffer.h` | 43 | 43 | not yet |

The counts are those of `udp-functions-20.2.1.json`, which lists every function. The
[work plan](../plans/lean-vulnerability-determination.md) lists the work items named in the last column.

## How they depend on each other

| Component | Calls these components | Called from outside the UDP code by |
|---|---|---|
| `codec` | – | Message handling in the server and the client, registration with the master server, demo and ghost files, teehistorian, the tools `demo_extract_chat` and `twping` |
| `packet` | – | Engine start and stop, demo and ghost files, the server's connectionless replies, 0.7 translation in the server and the client |
| `message-id` | `codec` | Message handling, startup registration of names, map and demo files, teehistorian, scores and saves, the tools `map_test` and `uuid` |
| `snapshot` | `message-id`, `codec` | The snapshot code of the server and the client, demo files, teehistorian, 0.7 translation in the client |
| `connection` | `packet` | Assertion logger (ring buffer only) |
| `server` | `connection`, `packet`, `codec` | The server's main loop, message sending, bans and kicks |
| `client` | `connection`, `packet` | The client's main loop, message sending and server browser, the tool `twping` |
| `console` | – | Remote console (`econ.cpp`) |
| `client-buffers` | `connection`: the shared base class `CRingBufferBase` | Console, chat and graphs of the client |

## What each component keeps

**`codec`**
- `CUnpacker`: start, current position and end of a buffer it does not own, and an error flag.
- `CAbstractPacker`: a buffer it does not own, its size, current position, end and an error flag. `CPacker`
  adds a buffer of 2,048 bytes and `CTeehistorianPacker` one of 64 KiB.

**`packet`**
- Limits: 1,400 bytes per packet, of which 3 are the header. A connectionless packet carries up to 1,394
  bytes and a chunk up to 1,023. A packet holds up to 255 chunks.
- `CNetBase` has three static members: the Huffman coder, set up once by `CNetBase::Init`, and two optional
  network log files.
- `CHuffman`: 513 tree nodes, a table of 1,024 entries for decoding, the start node and the node count.
- `CNetTokenCache`: known tokens and packets that wait for one. Only the client and the tool `twping` use it.

**`message-id`**
- `CUuidManager`: names in the order of their numbers and an index sorted by UUID. The one global manager is
  filled at startup and only read afterwards.

**`snapshot`**
- `CSnapshot`: size of the data and number of items, followed in memory by the offsets and the items. Limits:
  64 KiB and 1,024 items, types up to 0x7fff, IDs up to 0xffff.
- `CSnapshotBuilder`: the snapshot under construction and up to 64 extended item types.
- `CSnapshotDelta`: fixed sizes for 64 item types and traffic counters.
- `CSnapshotStorage`: a linked list of earlier snapshots in the order of their ticks.

**`connection`**
- `CNetConnection`: one of six states, the last sequence numbers sent, received and acknowledged (modulo
  1,024), tokens, times, the peer's address, the packet under construction, and 32 KiB of chunks that may have
  to be sent again.
- `CPacketChunkUnpacker`: one received packet, its sender, the connection it belongs to and the position of
  the next chunk. It belongs here and not to `packet` because it reads and changes the connection. A chunk with an
  unexpected number makes it ask for a resend.
- `CRingBufferBase`: linked blocks inside the memory of its owner, and a function called for each block it
  drops.

**`server`**
- `CNetServer`: the socket, the ban list, 128 connections, the seed for tokens, limits for new connections
  and unconnected senders, and the game's callbacks.

**`client`**
- `CNetClient`: a socket, one connection, the token cache and the STUN state.

**`console`**
- `CNetConsole`: a socket, the ban list and 4 connections. Each connection has a line buffer of 1,400 bytes.

## Where outside data enters

A function gets the role `entry` in a contract if all four hold:

1. Code outside its component calls it directly, or something outside the source does.
2. It gets data that came from outside the source, such as datagrams, map or demo files or a database. The data
   comes through an argument, through the object the function is called on because it was handed over earlier, or
   the function receives it itself. Data still counts after it was unpacked, converted or stored, and when it is
   sent on. Settings, the command line and the clock do not count.
3. The data decides what the function does: which way it goes, or how much memory it reads or writes, or where.
   Copying, comparing or converting a fixed number of bytes is not enough.
4. `main` or an outside interface named in the contract can reach it.

All other functions are `internal`, even if they are public. A finding can be confirmed only by a run that
starts at an entry or at the whole program.

| Component | Outside data | It arrives at |
|---|---|---|
| `codec` | Message bytes from datagrams, demo and ghost files | `CUnpacker::Reset` and the `Get` functions, `CVariableInt::Decompress`. Received values are packed again by the `Add` functions |
| `packet` | Datagrams, demo and ghost files | `CNetBase::UnpackPacketFlags`, `CNetBase::UnpackPacket`, `CNetChunkHeader::Unpack`, `CNetBase::Decompress`. Received data that is sent on passes through the sending functions, the client's token cache, `CNetChunkHeader::Pack` and `CNetBase::Compress`. The client also converts received pickups and player flags |
| `message-id` | Message numbers from datagrams; UUIDs from datagrams, map and demo files and the score database | `UnpackMessageId`, `CUuidManager::LookupUuid`, `ParseUuid` |
| `snapshot` | Demo files, snapshots and acknowledged ticks from datagrams | `CSnapshotDelta::UnpackDelta`, `CSnapshot::IsValid`, `CSnapshotDelta::CreateDelta`, `CSnapshotStorage::Get`, `CSnapshotStorage::PurgeUntil` |
| `connection` | Unpacked packets, and received data that is kept for later or sent on | `CPacketChunkUnpacker`, `CNetConnection::Feed`. Kept or forwarded data passes through `QueueChunk`, `Flush`, `Update`, `Disconnect` and `ResumeConnection` |
| `server` | Datagrams | `CNetServer::Recv` |
| `client` | Datagrams, the STUN servers in DDNet's info file | `CNetClient::Recv`, `CNetClient::Update`, `CNetClient::FeedStunServer`. What was received also decides what `Send`, `State` and `GetConnectivity` do |
| `console` | TCP data | `CNetConsole::Update`, `CNetConsole::Recv`, `CNetConsole::Send` |

Nothing is assumed about the values of these bytes. A published contract holds the exact list of entries.

## What is taken for granted about outside functions

These functions are not modeled. The last column says whether two calls with the same arguments and the same
memory can return different results. A model must then not treat them as equal.

Functions of the C library such as `fwrite` and `fclose` are described once for all projects, in
[`data/lean/libraries`](../../data/lean/libraries). A contract that reaches one names that file. The table below
comes from this project's own rows.

| Outside | What is assumed | Same call, different result |
|---|---|---|
| `net_udp_recv` | Returns 0, or the size of one datagram from 1 to 1,400 bytes. Content and sender are arbitrary. The bytes stay valid until the next call for that socket | yes |
| `net_udp_send` | Reads the given bytes. It can mark the socket as broken. Datagrams can be lost, repeated or reordered. It logs a line in two cases only, see below | yes |
| Creating, closing and checking sockets | Changes only the socket and the error number | yes |
| TCP functions | Received bytes are arbitrary and never more than asked for | yes |
| `time_get` | From 0 to 2^62 nanoseconds, which is 146 years. It can stay the same within one tick | yes |
| `secure_random_fill` | Fills exactly the requested bytes with unpredictable values, or stops the process | yes |
| `dbg_assert`, libstdc++ checks | A failed check stops the process and never returns | – |
| Logging | Changes memory of the UDP code only through the installed logger, see below | yes |
| `str_format`, `net_addr_str` | Stay within the given size and end the text with a zero byte | no |
| `fflush` for the two files of the network log | Needs an open stream and changes only its `FILE` object. A failed write can end the program | yes |
| SHA-256 (OpenSSL) | Computes the hash and does not fail | no |
| MD5 (OpenSSL), used to derive a UUID from a name | Computes the hash and does not fail | no |

A call of `str_format` or a logging function is covered only if its arguments fit the format string.

The server's logger sends each line to remote administrators, to a client whose command is running, and to console
clients. So it calls the UDP code while a UDP function is logging. This can change:

- in a client's connection: the packet being built (`m_Construct`), `m_Sequence`, `m_LastSendTime`, and the resend
  buffer `m_Buffer` with its blocks
- in a console connection: `m_State` and `m_aErrorString`
- the socket's flag that marks it as broken
- what the open files of the network log hold, but not which files are open

Each contract that reaches a logging or sending function has an `[[outside_use]]` row for it. The row says which of this
memory the contract's own functions read afterwards. The tool stops if one is missing. There are three cases:

- **The row's formal text says nothing about this memory.** No function of the contract reads it after the call. The
  shared text treats it as unchanged and says that no statement may claim so.
- **It lets an argument's memory change.** The arguments of the call lead to this memory. In `console`, the callbacks log
  the address text of a client, which lies in the console.
- **It says `changes elsewhere`.** A function reads this memory after the call, but no argument leads there. The assumption
  `LOG-LINE-CHANGES` then has a row for each function that can reach the call. It names the memory that can hold anything
  afterwards, the function that a log line can run, and the facts that this function needs and keeps. If one of these facts
  is false before the call, nothing is known about the call. `packet` and `connection` do this.

After a call of a sending or logging function, every global or static variable that can change may hold anything. If a
function then uses memory behind a pointer, a condition has to say `not_in_variable(p)`: the pointer leads into no such
variable. For `this_`, that is a duty of the callers of its own, such as `CONNECTION-NOT-IN-VARIABLE`. For an argument, it
is part of the condition that keeps the argument apart from the other memory. It is stated only if it is true for every
caller in every program of the contract. Where a caller does pass a static array, the condition names that array with
`in_variable`, and the row of each function that is called before the array is read says `keeps variable(<name>)`. The
game client passes such an array as the reason of `CNetConnection::Disconnect`. The functions called before are `time_get`
and `net_udp_send`.

`net_udp_send` logs only in two cases. Each contract that sends has a named assumption for both:

- The operating system reports a broken pipe. POSIX allows this only for a socket that was shut down for writing or is
  connection-mode. Neither is true of the UDP sockets here.
- The socket object has no open socket for the kind of the address, IPv4 or IPv6. The server sends only to addresses
  that it received through the same socket object. In the client and in `twping` a socket can be missing, but their
  loggers do not call the UDP code.

Facts that a class guarantees through its own code, such as a read position that stays inside its buffer, are
separate assumptions with `component_owner` as guarantor. Each lists every function that writes the state it
describes through a pointer, reference or object of the class, or copies onto memory that a member points to.
The tool finds these in the compiler's output, and stops if it finds none for a member. A copy into a plain
byte array that holds such an object has no class in that output, so the assumption itself names who makes
one. These assumptions are meant to be proved in Lean later.

Each of these facts also names the functions that make it true, keep it and end it. The hand-written part
gives the exceptions, and the tool fills in the rest:

- `established` lists the functions that make the fact true, of any class. Every other constructor or
  destructor of the classes in `state` ends it, and every other method keeps it.
- `ended` and `kept` add functions, also from other classes. `classes` replaces the classes in `state`.
- A name without template arguments stands for every instance. `Class::Name(pArgument)` stands only for the
  versions of a function that have this parameter.
- Some functions reach the object through an argument or their result instead of `this`. If the fact must hold
  when such a function is called, a `[[require]]` with `wording = true` says it in that function's words. If
  the function only makes or keeps it, the assumption says it under `wordings`, as pairs of a name and an
  expression.
- A function that keeps the fact without receiving the object gets a longer row: name, expression, a name for the
  object, and the ID of an assumption by the callers that keeps the object apart from what the function changes.
- A fact can also be about a static member such as `CNetBase::ms_DataLogSent`. It must then list every function that
  could change the variable, or the memory it leads to if the fact is about that. The tool stops if one is missing.

Functions of several components can keep the same fact, for example when a method of one component writes to
an object of another. A `[[fact]]` row in the shared file then holds its ID, text, `state`, `classes` and `lean`
expression. Each component names it in an `[[assumption]]` with only the ID and its own `established`, `kept`,
`ended` and `wordings`. The tool states the fact in each contract in the same words and names the other
contracts, because it is proved only when all of them have proved their part.

`starts_by` names an assumption about whoever creates the object with the fact already true. `needs` names the
other facts that a function needs to keep this one, mostly one that says where a stored pointer leads. For a shared
fact it belongs in the `[[fact]]` row, because every contract has to name the same ones.

A `[[require]]` with `confirms_only = true` states a limit that only the order of calls keeps. A
counterexample has to respect it, but a proof cannot use it.

## What cannot be modeled yet

Every function in the table has a model. Some things can still leave a finding undecided:

- **Calls through a stored function pointer:** The ring buffer and the server call functions whose addresses were
  stored earlier. The model stops at such a call unless a condition names the functions with `is_function`. The ring
  buffer and `console` do this. The callbacks of `console` are `CEcon::NewClientCallback` and `CEcon::DelClientCallback`.
  The model job can report a gap there, because `CServer::NewClientNoAuthCallback` and `CServer::DelClientCallback` have
  the same types and `server.cpp:3446` uses their addresses. The list is still complete: that line passes them to
  `CNetServer`, and only `econ.cpp:85` sets the callbacks of the console. The callbacks of the server have no names yet.
- **Contents of global variables:** A condition can name a variable, but the contracts do not say yet what the
  configuration holds or whether the network log is on.
- **What a connection holds after a log line:** On the server, a line can change a connection that the calling function
  uses afterwards. A proof then knows only that the facts listed in `LOG-LINE-CHANGES` are true again. A finding that
  depends on which values the connection holds after such a line stays undecided.

## Using the contracts in a run

The contracts call their target `ddnet`. A run names its target after the checkout folder, for example
`ddnet-20.2.1`. So the settings of [`job_lean_model_generation`](../operations/job_lean_model_generation.md) need
`target = "ddnet"`. Without it the job finds no contract for the target and ends as `NOT_APPLICABLE`.

The job takes every contract in `contracts_dir` that names this target, whatever its commit. So keep the contracts
of another DDNet version in a folder of their own.

## Regenerating

Run this on Linux from the repository root. `checkout` and `image` are described in
[the snapshot tool's README](../../tools/ddnet/README.md).

```sh
export PYTHONPATH=src:tools/ddnet
python tools/ddnet/ddnet.py checkout 20.2.1
python tools/ddnet/ddnet.py image 20.2.1
python tools/ddnet/udp_model.py database 20.2.1   # configure DDNet and generate its sources
python tools/ddnet/udp_model.py capture 20.2.1    # compile every file of the server, the client and the tools
python tools/ddnet/udp_model.py describe 20.2.1   # write the build record, function list and contracts
python tools/ddnet/udp_model.py lean 20.2.1       # compile a statement for each contract function
```

`list` prints every function, or those of one component (`list 20.2.1 codec`): its parameters, the facts it
needs, its callers and the programs they run in. A `+` marks a caller that the server never runs. `features`
orders the missing generator features by how many functions they block.

The first command that uses a capture reads all of its files once and saves what every later command needs to
know about them (`saved.jsonl` in the capture's folder, written by `saved_build.py`). Later commands read only the
files that they look into. A new capture or a new version of the generator is measured again.
