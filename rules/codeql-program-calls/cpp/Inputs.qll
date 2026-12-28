/** Untrusted input of a whole program: every place where outside data enters. */

import cpp
import semmle.code.cpp.ir.dataflow.DataFlow
import semmle.code.cpp.security.FlowSources
import Program

module Inputs {
  /**
   * Library functions that read outside data, whether or not the CodeQL library models them.
   * `argument` is the output argument, or -1 for the return value.
   */
  private predicate named(string name, int argument, string kind) {
    name = ["recv", "recvfrom", "WSARecv", "WSARecvFrom", "WSARecvEx", "recvmsg", "recvmmsg",
        "SSL_read", "SSL_read_ex", "BIO_read", "mbedtls_ssl_read", "gnutls_record_recv",
        "SDLNet_TCP_Recv", "SDLNet_UDP_Recv", "enet_host_service", "WinHttpReadData",
        "WinHttpReadDataEx", "WinHttpWebSocketReceive", "InternetReadFile", "InternetReadFileExA",
        "InternetReadFileExW", "zmq_recv", "bufferevent_read", "evbuffer_remove",
        "RIODequeueCompletion", "GetQueuedCompletionStatusEx", "WSAGetOverlappedResult",
        "mg_read"] and
    argument = 1 and
    kind = "network"
    or
    // A completion port hands over the OVERLAPPED of a finished read.
    name = "GetQueuedCompletionStatus" and argument = [2, 3] and kind = "network"
    or
    name = "AcceptEx" and argument = 2 and kind = "network"
    or
    name = "EOS_P2P_ReceivePacket" and argument = 5 and kind = "network"
    or
    name = ["ReadFile", "ReadFileEx", "read", "pread", "pread64", "_read", "SDL_RWread",
        "SDL_ReadIO", "gzread", "unzReadCurrentFile", "zip_fread", "GetOverlappedResult",
        "GetOverlappedResultEx", "NtReadFile", "ZwReadFile"] and
    argument = 1 and
    kind = "file"
    or
    name = ["fread", "fread_s", "_fread_nolock", "_fread_nolock_s", "fgets", "fgetws", "gets",
        "gets_s", "_getws", "_getws_s", "getline", "getdelim"] and
    argument = 0 and
    kind = "file"
    or
    name = "readlink" and argument = 1 and kind = "file"
    or
    name = ["fgetc", "getc", "fgetwc", "getwc", "_fgetc_nolock", "_getc_nolock", "_fgetwc_nolock",
        "SDL_LoadFile", "SDL_LoadFile_RW", "SDL_LoadFile_IO", "mmap", "mmap64", "MapViewOfFile",
        "MapViewOfFileEx", "readdir", "readdir64"] and
    argument = -1 and
    kind = "file"
    or
    name = ["FindFirstFileA", "FindFirstFileW", "FindNextFileA", "FindNextFileW"] and
    argument = 1 and
    kind = "file"
    or
    name = ["msgrcv", "mq_receive", "PeekNamedPipe", "ReadDirectoryChangesW"] and
    argument = 1 and
    kind = "ipc"
    or
    name = ["TransactNamedPipe", "CallNamedPipeA", "CallNamedPipeW"] and argument = 3 and kind = "ipc"
    or
    name = ["ReadConsoleA", "ReadConsoleW", "ReadConsoleInputA", "ReadConsoleInputW"] and
    argument = 1 and
    kind = "user_interface"
    or
    name = ["GetMessageA", "GetMessageW", "PeekMessageA", "PeekMessageW", "SDL_PollEvent",
        "SDL_WaitEvent", "SDL_WaitEventTimeout"] and
    argument = 0 and
    kind = "user_interface"
    or
    name = ["SDL_GetClipboardText", "GetClipboardData"] and argument = -1 and kind = "user_interface"
    or
    name = ["getenv", "secure_getenv", "_wgetenv", "GetEnvironmentStringsA",
        "GetEnvironmentStringsW"] and
    argument = -1 and
    kind = "environment"
    or
    name = ["GetEnvironmentVariableA", "GetEnvironmentVariableW"] and
    argument = 1 and
    kind = "environment"
    or
    name = ["getenv_s", "_wgetenv_s"] and argument = 1 and kind = "environment"
    or
    name = ["GetCommandLineA", "GetCommandLineW", "CommandLineToArgvW"] and
    argument = -1 and
    kind = "command_line"
    or
    name = ["RegGetValueA", "RegGetValueW"] and argument = 5 and kind = "registry"
    or
    name = ["RegQueryValueExA", "RegQueryValueExW"] and argument = 4 and kind = "registry"
    or
    name = ["sqlite3_column_text", "sqlite3_column_text16", "sqlite3_column_blob",
        "sqlite3_column_int", "sqlite3_column_int64", "sqlite3_column_double", "mysql_fetch_row",
        "PQgetvalue"] and
    argument = -1 and
    kind = "database"
  }

  /** Library functions that write everything they read to their arguments from `first` on. */
  private predicate scanner(string name, int first, string kind) {
    name = ["fscanf", "fscanf_s", "fwscanf", "fwscanf_s"] and first = 2 and kind = "file"
    or
    name = ["_fscanf_l", "_fscanf_s_l", "_fwscanf_l", "_fwscanf_s_l"] and first = 3 and kind = "file"
    or
    name = ["scanf", "scanf_s", "wscanf", "wscanf_s"] and first = 1 and kind = "user_interface"
  }

  /** Methods of library classes that read outside data. */
  private predicate method(MemberFunction f, int argument, string kind) {
    exists(string type, string name |
      type = f.getDeclaringType().getName() and
      name = f.getName() and
      libraryMethod(type, name, argument, kind)
    )
  }

  bindingset[type, name]
  private predicate libraryMethod(string type, string name, int argument, string kind) {
    type.matches("ISteamNetworking%") and
    kind = "network" and
    (
      name = ["ReceiveMessagesOnConnection", "ReceiveMessagesOnPollGroup", "ReceiveMessagesOnChannel"] and
      argument = 1
      or
      name = "ReadP2PPacket" and argument = 0
    )
    or
    type.matches("basic\\_%socket%") and
    name = ["receive", "receive_from", "read_some", "async_receive", "async_receive_from",
        "async_read_some"] and
    argument = 0 and
    kind = "network"
  }

  /**
   * A function of the project that has the name of a library function. That a function has a body
   * says nothing: C libraries define `recv`, `fread` or `scanf` inline in their headers.
   */
  private predicate ownBody(Function f) {
    exists(f.getBlock()) and Program::inSource(f.getBlock().getFile())
  }

  /** `call` reads outside data into its argument `argument` (-1: its return value). */
  predicate reader(Call call, int argument, string kind) {
    exists(Function f | f = call.getTarget() and not ownBody(f) |
      not f instanceof MemberFunction and
      (
        named(f.getName(), argument, kind)
        or
        exists(int first | scanner(f.getName(), first, kind) |
          argument in [first .. call.getNumberOfArguments() - 1]
        )
      )
      or
      method(f, argument, kind)
    )
  }

  /** `call` registers its argument `argument` with a library that calls it with outside data. */
  private predicate inputCallback(Call call, int argument, int parameter, string kind) {
    call.getTarget().getName() = "curl_easy_setopt" and
    argument = 2 and
    kind = "network" and
    exists(string option | option = call.getArgument(1).getValue() |
      // CURLOPT_WRITEFUNCTION and CURLOPT_HEADERFUNCTION
      option = ["20011", "20079"] and parameter = 0
      or
      // CURLOPT_DEBUGFUNCTION
      option = "20094" and parameter = 2
    )
    or
    exists(string name | name = call.getTarget().getName() |
      // The completion routine of an overlapped read gets its OVERLAPPED.
      parameter = 2 and
      (
        name = "WSARecv" and argument = 6 and kind = "network"
        or
        name = "WSARecvFrom" and argument = 8 and kind = "network"
        or
        name = ["BindIoCompletionCallback", "CreateThreadpoolIo"] and argument = 1 and kind = "network"
        or
        name = "ReadFileEx" and argument = 4 and kind = "file"
        or
        name = ["uv_read_start", "uv_udp_recv_start"] and argument = 2 and kind = "network"
      )
      or
      name = "WinHttpSetStatusCallback" and argument = 1 and parameter = 3 and kind = "network"
      or
      name = ["CreateWindowExA", "CreateWindowExW", "SetWindowsHookExA", "SetWindowsHookExW"] and
      argument = 1 and
      parameter = [2, 3] and
      kind = "user_interface"
      or
      name = ["async_receive", "async_receive_from", "async_read_some"] and
      argument = call.getNumberOfArguments() - 1 and
      parameter = 1 and
      kind = "network"
    )
  }

  /** Outside data arrives in parameter `i` of `f`, which a library or the system calls. */
  private predicate inputParameter(Function f, int i, string api, string kind) {
    exists(Call call, int argument |
      inputCallback(call, argument, i, kind) and
      f = Program::named(call.getArgument(argument)) and
      api = call.getTarget().getName()
    )
    or
    // The callback of a libwebsockets protocol table.
    i = 3 and
    f.getParameter(1).getUnspecifiedType().(Enum).getName() = "lws_callback_reasons" and
    exists(f.getBlock()) and
    api = "lws_protocols" and
    kind = "network"
    or
    f.hasGlobalName(["main", "wmain", "SDL_main"]) and
    i = 1 and
    exists(f.getBlock()) and
    api = f.getName() and
    kind = "command_line"
  }

  private string modelled(FlowSource n) {
    n instanceof RemoteFlowSource and result = "remote"
    or
    n instanceof LocalFlowSource and result = "local"
  }

  private Call producing(DataFlow::Node n) {
    result.getAnArgument() = n.asDefiningArgument(_)
    or
    result = n.asExpr()
    or
    result = n.asIndirectExpr(_)
    or
    result.getQualifier() = n.asDefiningArgument(_)
  }

  /** A file stream holds the content of its file. */
  private predicate fileStream(FunctionCall call) {
    exists(MemberFunction f | f = call.getTarget() |
      f.getDeclaringType().getName().matches(["basic\\_ifstream%", "basic\\_fstream%"]) and
      (f instanceof Constructor or f.getName() = "open") and
      call.getNumberOfArguments() > 0
    )
  }

  /** The CodeQL library models `call`, which data flow leaves out because its loop belongs to no function. */
  private predicate outsideDataFlow(Call call, string output, string kind) {
    not exists(call.getEnclosingFunction()) and
    exists(FunctionOutput to |
      call.getTarget().(RemoteFlowSourceFunction).hasRemoteFlowSource(call, to, _) and kind = "remote"
      or
      call.getTarget().(LocalFlowSourceFunction).hasLocalFlowSource(call, to, _) and kind = "local"
    |
      exists(int i | to.isParameterDeref(i, _) and output = "argument " + i.toString())
      or
      (to.isReturnValue() or to.isReturnValueDeref(_)) and output = "return"
    )
  }

  /**
   * Outside data enters at `at`: the call that reads it or the parameter it arrives in. `api` is the
   * function that reads it and `output` where it arrives: `return`, `object`, `argument N` or
   * `parameter N`.
   */
  predicate input(Element at, string api, string output, string kind) {
    exists(Call call, int i |
      reader(call, i, kind) and
      at = call and
      api = call.getTarget().getName() and
      (if i = -1 then output = "return" else output = "argument " + i.toString())
    )
    or
    exists(Call call |
      fileStream(call) and
      at = call and
      api = "std::ifstream" and
      output = "object" and
      kind = "file"
    )
    or
    exists(DataFlow::Node n, Call call |
      call = producing(n) and
      not reader(call, _, _) and
      kind = modelled(n) and
      at = call and
      api = Program::name(call.getTarget())
    |
      exists(int i | n.asDefiningArgument(_) = call.getArgument(i) | output = "argument " + i.toString())
      or
      n.asDefiningArgument(_) = call.getQualifier() and output = "object"
      or
      (n.asExpr() = call or n.asIndirectExpr(_) = call) and output = "return"
    )
    or
    exists(Call call |
      outsideDataFlow(call, output, kind) and
      not reader(call, _, _) and
      at = call and
      api = Program::name(call.getTarget())
    )
    or
    exists(Function f, int i |
      inputParameter(f, i, api, kind) and at = f.getParameter(i) and output = "parameter " + i.toString()
    )
  }

  /** The key of the function, or of the shared code, that gets the input at `at`; empty when nothing tells it. */
  string inputKey(Element at) {
    input(at, _, _, _) and
    (
      result = Program::ownerKey(at)
      or
      Program::lost(at) and result = ""
      or
      exists(Function f |
        f = at.(Parameter).getFunction() and Program::inProgram(f) and result = Program::key(f)
      )
    )
  }

  /** `e` names something the operating system writes itself, not a person or another program. */
  private predicate systemSource(Expr e) {
    e.getAChild*().(StringLiteral).getValue().regexpMatch("/dev/u?random|/proc/.*|/sys/.*")
  }

  /** `v` only ever stands for such a source. */
  private predicate systemHandle(Variable v) {
    systemSource(v.getAnAssignedValue()) and
    forall(Expr e | e = v.getAnAssignedValue() and not exists(e.getValue()) | systemSource(e))
  }

  /** `n` is what a call reads from such a source, for example random numbers. */
  predicate systemData(DataFlow::Node n) {
    exists(Call c, Expr handle |
      handle = c.getAnArgument() and
      (
        systemSource(handle)
        or
        exists(Variable v | systemHandle(v) and handle.getAChild*() = v.getAnAccess())
      )
    |
      n.asDefiningArgument(_) = c.getAnArgument() or
      n.asExpr() = c or
      n.asIndirectExpr(_) = c
    )
  }

  /** The kinds of input an attacker can control without already running code as this user. */
  private predicate untrusted(string kind) { kind = ["network", "remote", "ipc", "file"] }

  /** Reads into several buffers at once, which an array of structures points to. */
  private predicate scatterReader(Call call, string kind) {
    call.getTarget().getName() =
      ["recvmsg", "recvmmsg", "readv", "preadv", "WSARecv", "WSARecvFrom", "WSARecvMsg"] and
    (if call.getTarget().getName() = ["readv", "preadv"] then kind = "file" else kind = "network")
  }

  /** `v` is a buffer that the program enters in the buffer list of a scattered read. */
  private predicate scatterBuffer(Variable v) {
    exists(Assignment a, Field pointer |
      pointer = a.getLValue().(FieldAccess).getTarget() and
      pointer.getDeclaringType().getName() = ["iovec", "_WSABUF", "WSABUF"] and
      pointer.getName() = ["iov_base", "buf"] and
      v.getAnAccess() = a.getRValue().getAChild*()
    )
  }

  /** `n` holds untrusted data that enters at `at`. */
  predicate untrustedNode(DataFlow::Node n, Element at, string kind) {
    untrusted(kind) and
    (
      exists(string output | input(at, _, output, kind) |
        exists(int i |
          n.asDefiningArgument(_) = at.(Call).getArgument(i) and
          output = "argument " + i.toString()
        )
        or
        output = "parameter " + at.(Parameter).getIndex().toString() and
        (n.asParameter() = at or n.asParameter(_) = at)
        or
        output = "return" and
        (n.asExpr() = at or n.asIndirectExpr(_) = at)
        or
        output = "object" and
        (n.asDefiningArgument(_) = at.(Call).getQualifier() or n.asExpr() = at)
      )
      or
      // The buffers of a scattered read, where the function that reads them hands them on.
      exists(Function f, VariableAccess buffer, Expr e |
        scatterReader(at, kind) and
        f = Program::owner(at) and
        scatterBuffer(buffer.getTarget()) and
        buffer.getEnclosingFunction() = f and
        (e = buffer or e.(ArrayExpr).getArrayBase() = buffer) and
        (n.asExpr() = e or n.asIndirectExpr(_) = e)
      )
    )
  }
}
