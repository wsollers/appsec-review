"""What functions of installed libraries can write in the memory of a program.

``writing`` uses this to find out which variables a compiled function can change. The entries come from the
documentation of glibc, libstdc++, the C++ ABI and zlib. A function that is not here can write anything. So these are
left out on purpose: functions that call back (``qsort``, ``pthread_create``, streams with virtual members), functions that
write later through a pointer they were given (``strtok``), and functions that nobody has checked.

Only memory of the program is meant. ``errno`` and a library's own state are not mentioned.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Literal

from .contracts import LIBC


@dataclass(frozen=True)
class Rule:
    """``writes`` are the arguments through which the function can write, counted from 0.

    From argument ``rest`` on it can write through all of them, and with ``deep`` also through the pointers they lead to.
    If argument ``format`` is a fixed format that only prints, it does not. ``pointers`` says that it
    can store an address it was given. ``result`` says where a returned pointer leads: to memory of its ``own`` that is no
    variable of the program, into what it was ``given``, or to a place that is not known (``foreign``).
    """

    writes: tuple[int, ...] = ()
    result: Literal["own", "given", "foreign"] = "own"
    pointers: bool = False
    rest: int | None = None
    format: int | None = None
    deep: bool = False


def _table(*rows: tuple[str, Rule]) -> dict[str, Rule]:
    return {name: rule for names, rule in rows for name in names.split()}


_KEEPS = Rule()
_FIRST = Rule((0,))
_SECOND = Rule((1,))
_FINDS = Rule(result="given")
_FILLS = Rule((0,), "given")
_PARSES = Rule((1,), pointers=True)

#: Functions of the C library.
_C = _table(
    ("memcmp bcmp strlen strnlen strcmp strncmp strcasecmp strncasecmp strcoll strspn strcspn", _KEEPS),
    ("isalnum isalpha isblank iscntrl isdigit isgraph islower isprint ispunct isspace isupper isxdigit", _KEEPS),
    ("tolower toupper atoi atol atoll atof abs labs llabs rand srand random srandom", _KEEPS),
    ("sin cos tan asin acos atan atan2 sinh cosh tanh exp exp2 log log2 log10 pow sqrt cbrt hypot", _KEEPS),
    ("floor ceil round trunc rint nearbyint fmod fabs lround llround lrint llrint ldexp fmin fmax", _KEEPS),
    ("sinf cosf tanf asinf acosf atanf atan2f sinhf coshf tanhf expf exp2f logf log2f log10f powf sqrtf", _KEEPS),
    ("cbrtf hypotf floorf ceilf roundf truncf rintf nearbyintf fmodf fabsf lroundf llroundf ldexpf fminf fmaxf", _KEEPS),
    ("memchr memrchr rawmemchr strchr strrchr strchrnul strstr strcasestr strpbrk basename", _FINDS),
    ("memcpy memmove mempcpy memset strcpy strncpy stpcpy stpncpy strcat strncat", _FILLS),
    ("strdup strndup", _KEEPS),
    ("strtol strtoul strtoll strtoull strtod strtof strtold strtoimax strtoumax", _PARSES),
    ("__isoc23_strtol __isoc23_strtoul __isoc23_strtoll __isoc23_strtoull", _PARSES),
    # These end each part inside the text itself, which the saved pointer leads to.
    ("strsep strtok_r __strtok_r", Rule(result="given", pointers=True, rest=0, deep=True)),
    ("strftime", _FIRST),
    ("malloc calloc realloc reallocarray free aligned_alloc memalign malloc_usable_size", _KEEPS),
    ("posix_memalign", _FIRST),
    ("printf", Rule(format=0, rest=1)),
    ("fprintf dprintf", Rule(format=1, rest=2)),
    ("sprintf asprintf", Rule((0,), format=1, rest=2)),
    ("snprintf", Rule((0,), format=2, rest=3)),
    ("vprintf", Rule(format=0, rest=1, deep=True)),
    ("vfprintf vdprintf", Rule(format=1, rest=2, deep=True)),
    ("vsprintf vasprintf", Rule((0,), format=1, rest=2, deep=True)),
    ("vsnprintf", Rule((0,), format=2, rest=3, deep=True)),
    ("scanf __isoc99_scanf __isoc23_scanf", Rule(rest=1)),
    ("sscanf fscanf __isoc99_sscanf __isoc99_fscanf __isoc23_sscanf __isoc23_fscanf", Rule(rest=2)),
    ("vsscanf vfscanf __isoc99_vsscanf __isoc99_vfscanf __isoc23_vsscanf __isoc23_vfscanf", Rule(rest=2, deep=True)),
    ("puts putchar fputs fputc putc fwrite fgetc getc getchar ungetc perror", _KEEPS),
    ("fopen fopen64 fdopen freopen tmpfile tmpfile64 fclose fflush fseek fseeko ftell ftello rewind", _KEEPS),
    ("feof ferror clearerr fileno remove rename", _KEEPS),
    ("fread", _FIRST),
    ("fgets", _FILLS),
    ("getline", Rule((0, 1))),
    ("open open64 openat creat close write pwrite lseek lseek64 fsync fdatasync ftruncate truncate unlink rmdir", _KEEPS),
    ("mkdir access chmod dup dup2 isatty umask getpid getppid getuid geteuid getgid sysconf sleep usleep", _KEEPS),
    ("read pread stat stat64 lstat lstat64 fstat fstat64 readlink nanosleep", _SECOND),
    ("pipe poll gethostname uname", _FIRST),
    ("fcntl fcntl64", Rule(rest=2)),
    # Some requests write into a buffer whose address is in the structure they get, such as SIOCGIFCONF.
    ("ioctl", Rule(rest=2, deep=True)),
    ("select", Rule((1, 2, 3, 4))),
    ("getcwd", Rule((0,), "given")),
    ("realpath", Rule((1,), "given")),
    ("opendir closedir readdir readdir64", _KEEPS),
    ("socket bind listen connect shutdown send sendto sendmsg setsockopt freeaddrinfo", _KEEPS),
    ("htons htonl ntohs ntohl inet_addr inet_ntoa gai_strerror if_nametoindex", _KEEPS),
    ("accept getsockname getpeername", Rule((1, 2))),
    ("recv sendmmsg", _SECOND),
    ("recvfrom", Rule((1, 4, 5))),
    ("recvmsg recvmmsg", Rule(rest=1, deep=True)),
    # TCP_ZEROCOPY_RECEIVE has the address of a buffer in its structure.
    ("getsockopt", Rule(rest=3, deep=True)),
    ("getaddrinfo", Rule((3,))),
    ("inet_ntop", Rule((2,), "given")),
    ("inet_pton", Rule((2,))),
    ("time mktime timegm", _FIRST),
    ("clock difftime tzset localtime gmtime asctime ctime", _KEEPS),
    ("clock_gettime clock_getres", _SECOND),
    ("gettimeofday", Rule((0, 1))),
    ("localtime_r gmtime_r", Rule((1,), "given")),
    ("getrandom getentropy arc4random_buf", _FIRST),
    ("arc4random arc4random_uniform", _KEEPS),
    ("getenv secure_getenv setlocale", Rule(result="foreign")),
    ("setenv unsetenv", _KEEPS),
    ("strerror", _KEEPS),
    ("strerror_r __xpg_strerror_r", Rule((1,), "given")),
    ("__errno_location __ctype_b_loc __ctype_tolower_loc __ctype_toupper_loc __ctype_get_mb_cur_max", _KEEPS),
    ("exit _exit _Exit quick_exit abort __assert_fail __stack_chk_fail", _KEEPS),
    ("pthread_self pthread_equal", _KEEPS),
    ("pthread_mutex_init pthread_mutex_lock pthread_mutex_trylock pthread_mutex_unlock pthread_mutex_destroy", _FIRST),
    ("pthread_mutexattr_init pthread_mutexattr_settype pthread_mutexattr_destroy", _FIRST),
)
#: Allocation functions of C++, for one object, an array, a size, an alignment and without exceptions.
_NEW = _table(
    ("_Znwm _Znam _ZnwmRKSt9nothrow_t _ZnamRKSt9nothrow_t _ZnwmSt11align_val_t _ZnamSt11align_val_t", _KEEPS),
    ("_ZdlPv _ZdaPv _ZdlPvm _ZdaPvm _ZdlPvRKSt9nothrow_t _ZdaPvRKSt9nothrow_t", _KEEPS),
    ("_ZdlPvSt11align_val_t _ZdaPvSt11align_val_t _ZdlPvmSt11align_val_t _ZdaPvmSt11align_val_t", _KEEPS),
)
#: The C++ ABI, exceptions of the standard library, and zlib.
_OTHER = _table(
    ("__cxa_guard_acquire __cxa_guard_release __cxa_guard_abort", _FIRST),
    ("__cxa_atexit __cxa_thread_atexit __cxa_allocate_exception __cxa_free_exception", _KEEPS),
    ("__cxa_throw __cxa_rethrow __cxa_end_catch _Unwind_Resume __cxa_pure_virtual __cxa_bad_cast", _KEEPS),
    ("__cxa_throw_bad_array_new_length __clang_call_terminate _ZSt9terminatev", _KEEPS),
    ("__cxa_begin_catch __cxa_get_exception_ptr", Rule(result="foreign")),
    ("__dynamic_cast", _FINDS),
    ("_ZNSt9exceptionD1Ev _ZNSt9exceptionD2Ev _ZNSt11logic_errorD1Ev _ZNSt11logic_errorD2Ev", _FIRST),
    ("_ZNSt13runtime_errorD1Ev _ZNSt13runtime_errorD2Ev _ZNSt12out_of_rangeD1Ev _ZNSt12length_errorD1Ev", _FIRST),
    ("_ZNSt16invalid_argumentD1Ev _ZNSt12domain_errorD1Ev _ZNSt11range_errorD1Ev _ZNSt14overflow_errorD1Ev", _FIRST),
    ("_ZNSt11logic_errorC1EPKc _ZNSt11logic_errorC2EPKc _ZNSt13runtime_errorC1EPKc _ZNSt13runtime_errorC2EPKc", _FIRST),
    ("_ZNSt12out_of_rangeC1EPKc _ZNSt12length_errorC1EPKc _ZNSt16invalid_argumentC1EPKc", _FIRST),
    ("_ZNSt12out_of_rangeC2EPKc _ZNSt12out_of_rangeD2Ev", _FIRST),
    ("_ZNSt11logic_errorC1ERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE", _FIRST),
    ("_ZNSt11logic_errorC2ERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE", _FIRST),
    ("_ZNSt13runtime_errorC1ERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE", _FIRST),
    ("_ZNSt13runtime_errorC2ERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE", _FIRST),
    ("_ZNSt12out_of_rangeC1ERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE", _FIRST),
    ("_ZNSt12out_of_rangeC2ERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE", _FIRST),
    ("_ZNSt12length_errorC1ERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE", _FIRST),
    ("_ZNSt16invalid_argumentC1ERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE", _FIRST),
    # These do not come back: a failed check of the library itself, and what it throws.
    ("_ZSt21__glibcxx_assert_failPKciS0_S0_ _ZSt20__throw_system_errori _ZSt16__throw_bad_castv", _KEEPS),
    ("_ZSt24__throw_out_of_range_fmtPKcz _ZSt21__throw_runtime_errorPKc _ZSt20__throw_future_errori", _KEEPS),
    ("_ZNSt6chrono3_V212steady_clock3nowEv _ZNSt6chrono3_V212system_clock3nowEv", _KEEPS),
    ("crc32 adler32", _KEEPS),
)  # fmt: skip
#: A member of std::string can write to the string and its text, and the string holds the address of its own text.
_MEMBER = Rule((0,), "given", pointers=True)
_STRING = "St7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE"
#: Const members that write through an argument: the first one is the place of the result, the second a buffer.
_CONST = {"6substr": (0,), "13get_allocator": (0,), "4copy": (1,)}

#: If the program defines one of these itself, functions of the libraries can call that one.
REPLACEABLE = frozenset(_C) | frozenset(_NEW)
#: With these a program hands a library code or memory that the functions above then use at any time.
TAKES_MORE = frozenset(
    "_ZSt15set_new_handlerPFvvE register_printf_function register_printf_specifier register_printf_modifier "
    "register_printf_type fopencookie fmemopen open_memstream open_wmemstream setvbuf setbuf setbuffer initstate".split()
)


def rule(name: str) -> Rule | None:
    """The rule for a function that the build does not compile, or None if nothing is known about it."""
    if found := _C.get(name) or _NEW.get(name) or _OTHER.get(name):
        return found
    if name.startswith(f"_ZNK{_STRING}"):
        member = name.removeprefix(f"_ZNK{_STRING}")
        return replace(_MEMBER, writes=next((n for start, n in _CONST.items() if member.startswith(start)), ()))
    if name.startswith(f"_ZN{_STRING}"):
        # The second argument is an address the member writes to, unless it leads to something const or is a number.
        second = name.removeprefix(f"_ZN{_STRING}").partition("E")[2]
        return _MEMBER if second.startswith(("PK", "RK", "m", "c", "v")) else replace(_MEMBER, writes=(0, 1))
    op = LIBC[name].op if name in LIBC else ""
    if op.startswith("StdString."):
        return replace(_MEMBER, writes=tuple(range(8)))
    return _KEEPS if op in ("Libc.throwMsg", "Libc.throwStd") else None
