#!/usr/bin/env python3
"""The library prototype tables, made from sources whose licences allow a table like this one.

    python3 scripts/library_prototypes.py            download the sources, if they are not here, and write the tables
    python3 scripts/library_prototypes.py --check    compare the tables with what g++ says of the headers installed here
                                          --calibrate   the same with mistakes planted: every one has to be found

One line a function: its name as a linker sees it, a tab, one letter a parameter, `>`, the
result's letter, and `!` where its source says it does not return. A letter is a class and a
width, and nothing of a source is copied but the names:

    b w d q  a signed integer of 8, 16, 32, 64 bits     B W D Q  an unsigned one
    p  a pointer      f g x  float, double, long double      v  nothing      .  variadic, past here

They are of x86-64: a `long` is 32 bits on one system and 64 on the other, so each has its own.

What they are made of is in `SOURCES`: musl's headers for the C library, libc++abi's and
libunwind's for what a C++ compiler calls by itself, and the `windows-sys` crate, which is
generated from Microsoft's metadata, for Windows. What the C library of a Linux system has and
musl does not is written here by hand from the Linux Standard Base ([`LSB`]). The headers of
glibc, of mingw-w64 and of GCC are read by `--check` alone, which prints and writes nothing of
them: g++ deduces every parameter by a template, says which symbol the name is, and each name
that both know has to agree. A name the two declare differently is in [`APART`] with the reason,
and in no table. Left out and counted: a structure by value, a type of no letter, two
declarations that differ.
"""
import collections, concurrent.futures, glob, hashlib, io, os, re, subprocess, sys, tarfile, tempfile, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = f"{ROOT}/crates/n0xis-core/src/prototypes"
KEPT = f"{ROOT}/target/prototype-sources"
ENV = dict(os.environ, LC_ALL="C", LANG="C")
PE = "x86_64-w64-mingw32"
FORTIFY = ["-O2", "-D_FORTIFY_SOURCE=2"]
LLVM = "https://raw.githubusercontent.com/llvm/llvm-project/llvmorg-21.1.0"
# name: (what it is, its licence, [(URL, SHA-256)]). The notices are in signatures/NOTICE.
SOURCES = {
    "musl": ("musl 1.2.6, its public headers", "MIT",
             [("https://musl.libc.org/releases/musl-1.2.6.tar.gz", "d585fd3b613c66151fc3249e8ed44f77020cb5e6c1e635a616d3f9f82460512a")]),
    "llvm": ("libc++abi and libunwind of LLVM 21.1.0, cxxabi.h and unwind.h", "Apache-2.0 WITH LLVM-exception",
             [(f"{LLVM}/libcxxabi/include/cxxabi.h", "3c2ca8786f9419e1151a5fe92b8dbdcdadf0bde3011e7154d60b172b67ff4ebc"),
              (f"{LLVM}/libcxxabi/include/__cxxabi_config.h", "89b25940fbc47b64747e867cb0b023e04a4c9151a577cd45bf636d56b81a4422"),
              (f"{LLVM}/libunwind/include/unwind.h", "e4a58637fc8ca1d29cd600c3c4416aafed50085edf276fa076214c8d81c263f0"),
              (f"{LLVM}/libunwind/include/unwind_itanium.h", "c8cc61d806e13a2e75e93f1c15afd432f93a99283d27d15f5a28a3ebee989cba"),
              (f"{LLVM}/libunwind/include/__libunwind_config.h", "5e963e752482bf8cefcabbb6b4f3f09ae3bff247f59b7a2f1d8fcabbe539c18b")]),
    "windows-sys": ("windows-sys 0.61.2, generated from Microsoft's win32metadata", "MIT OR Apache-2.0",
                    [("https://static.crates.io/crates/windows-sys/windows-sys-0.61.2.crate", "ae137229bcbd6cdf0f7b80a31df61766145077ddf49416a728b02cb3921ff3fc")]),
}
MADE_OF = {"linux": ["musl"], "runtime": ["llvm"], "windows": ["windows-sys", "musl"]}
# The same file elsewhere: what it has to be is its hash.
MIRRORS = {"https://musl.libc.org/releases/musl-1.2.6.tar.gz": "https://distfiles.alpinelinux.org/distfiles/edge/musl-1.2.6.tar.gz"}

# What a Linux system's C library has and musl's headers do not, written by hand from the text of
# the Linux Standard Base Core Specification 5.0 (refspecs.linuxfoundation.org, the data
# definitions and the interface pages of libc and libm). A structure's name is of no matter for a
# letter, so each pointer to one is a `void *`. What that text does not have is not here either:
# every `__isoc99_*` and `__isoc23_*` name (whoever reads the table takes the plain name's line for
# them), and `__fdelt_chk`, `__asprintf_chk`, `__poll_chk` and the like, which came after it. The last five of the runtime are in no header: libc++abi says
# them where it defines them, in src/private_typeinfo.cpp and src/cxa_exception.h.
TYPES = """
typedef unsigned long size_t; typedef long ssize_t; typedef int wchar_t; typedef unsigned int wint_t;
typedef long off_t; typedef long off64_t; typedef unsigned int mode_t; typedef int pid_t;
typedef void FILE; typedef void DIR; typedef void mbstate_t; typedef __builtin_va_list va_list;
typedef void (*sighandler_t)(int); typedef int int32_t;
"""
LSB = {"linux": """
const unsigned short **__ctype_b_loc(void); const int32_t **__ctype_tolower_loc(void); const int32_t **__ctype_toupper_loc(void);
int _tolower(int); int _toupper(int);
void __chk_fail(void) __attribute__((noreturn)); void *__rawmemchr(const void *, int); long __sysconf(int);
int __libc_start_main(int (*)(int, char **, char **), int, char **, void (*)(void), void (*)(void), void (*)(void), void *);
int __register_atfork(void (*)(void), void (*)(void), void (*)(void), void *);
int __getpagesize(void); pid_t __getpgid(pid_t); int __sigsetjmp(void *, int); sighandler_t __sysv_signal(int, sighandler_t);
char *__xpg_basename(char *); int __xpg_sigpause(int); int __xpg_strerror_r(int, char *, size_t);
int __isinf(double); int __isinff(float); int __isinfl(long double); int __isnan(double); int __isnanf(float); int __isnanl(long double);
int __finite(double); int __finitef(float); int __finitel(long double); int finitel(long double);
char *__strdup(const char *); char *__strtok_r(char *, const char *, char **); void *__mempcpy(void *, const void *, size_t); char *__stpcpy(char *, const char *);
double __strtod_internal(const char *, char **, int); float __strtof_internal(const char *, char **, int); long double __strtold_internal(const char *, char **, int);
long __strtol_internal(const char *, char **, int, int); long long __strtoll_internal(const char *, char **, int, int);
unsigned long __strtoul_internal(const char *, char **, int, int); unsigned long long __strtoull_internal(const char *, char **, int, int);
double __wcstod_internal(const wchar_t *, wchar_t **, int); float __wcstof_internal(const wchar_t *, wchar_t **, int); long double __wcstold_internal(const wchar_t *, wchar_t **, int);
long __wcstol_internal(const wchar_t *, wchar_t **, int, int); unsigned long __wcstoul_internal(const wchar_t *, wchar_t **, int, int);
long long strtoq(const char *, char **, int); unsigned long long strtouq(const char *, char **, int); long long wcstoq(const wchar_t *, wchar_t **, int); unsigned long long wcstouq(const wchar_t *, wchar_t **, int);

int __printf_chk(int, const char *, ...); int __fprintf_chk(FILE *, int, const char *, ...); int __sprintf_chk(char *, int, size_t, const char *, ...); int __snprintf_chk(char *, size_t, int, size_t, const char *, ...);
int __vprintf_chk(int, const char *, va_list); int __vfprintf_chk(FILE *, int, const char *, va_list); int __vsprintf_chk(char *, int, size_t, const char *, va_list); int __vsnprintf_chk(char *, size_t, int, size_t, const char *, va_list);
int __wprintf_chk(int, const wchar_t *, ...); int __fwprintf_chk(FILE *, int, const wchar_t *, ...); int __swprintf_chk(wchar_t *, size_t, int, size_t, const wchar_t *, ...);
int __vwprintf_chk(int, const wchar_t *, va_list); int __vfwprintf_chk(FILE *, int, const wchar_t *, va_list); int __vswprintf_chk(wchar_t *, size_t, int, size_t, const wchar_t *, va_list);
void __syslog_chk(int, int, const char *, ...); void __vsyslog_chk(int, int, const char *, va_list);
void *__memcpy_chk(void *, const void *, size_t, size_t); void *__memmove_chk(void *, const void *, size_t, size_t); void *__mempcpy_chk(void *, const void *, size_t, size_t); void *__memset_chk(void *, int, size_t, size_t);
char *__stpcpy_chk(char *, const char *, size_t); char *__stpncpy_chk(char *, const char *, size_t, size_t); char *__strcat_chk(char *, const char *, size_t); char *__strcpy_chk(char *, const char *, size_t);
char *__strncat_chk(char *, const char *, size_t, size_t); char *__strncpy_chk(char *, const char *, size_t, size_t);
wchar_t *__wcpcpy_chk(wchar_t *, const wchar_t *, size_t); wchar_t *__wcpncpy_chk(wchar_t *, const wchar_t *, size_t, size_t); wchar_t *__wcscat_chk(wchar_t *, const wchar_t *, size_t); wchar_t *__wcscpy_chk(wchar_t *, const wchar_t *, size_t);
wchar_t *__wcsncat_chk(wchar_t *, const wchar_t *, size_t, size_t); wchar_t *__wcsncpy_chk(wchar_t *, const wchar_t *, size_t, size_t);
wchar_t *__wmemcpy_chk(wchar_t *, const wchar_t *, size_t, size_t); wchar_t *__wmemmove_chk(wchar_t *, const wchar_t *, size_t, size_t); wchar_t *__wmempcpy_chk(wchar_t *, const wchar_t *, size_t, size_t); wchar_t *__wmemset_chk(wchar_t *, wchar_t, size_t, size_t);
size_t __mbsnrtowcs_chk(wchar_t *, const char **, size_t, size_t, mbstate_t *, size_t); size_t __mbsrtowcs_chk(wchar_t *, const char **, size_t, mbstate_t *, size_t); size_t __mbstowcs_chk(wchar_t *, const char *, size_t, size_t);
size_t __wcrtomb_chk(char *, wchar_t, mbstate_t *, size_t); size_t __wcsnrtombs_chk(char *, const wchar_t **, size_t, size_t, mbstate_t *, size_t); size_t __wcsrtombs_chk(char *, const wchar_t **, size_t, mbstate_t *, size_t);
size_t __wcstombs_chk(char *, const wchar_t *, size_t, size_t); int __wctomb_chk(char *, wchar_t, size_t);
char *__fgets_chk(char *, size_t, int, FILE *); char *__fgets_unlocked_chk(char *, size_t, int, FILE *); wchar_t *__fgetws_chk(wchar_t *, size_t, int, FILE *); wchar_t *__fgetws_unlocked_chk(wchar_t *, size_t, int, FILE *);
ssize_t __read_chk(int, void *, size_t, size_t); ssize_t __pread_chk(int, void *, size_t, off_t, size_t); ssize_t __pread64_chk(int, void *, size_t, off64_t, size_t); ssize_t __readlink_chk(const char *, char *, size_t, size_t);
ssize_t __recv_chk(int, void *, size_t, size_t, int); ssize_t __recvfrom_chk(int, void *, size_t, size_t, int, void *, void *); char *__realpath_chk(const char *, char *, size_t); char *__getcwd_chk(char *, size_t, size_t);
size_t __confstr_chk(int, char *, size_t, size_t); int __getgroups_chk(int, void *, size_t); int __gethostname_chk(char *, size_t, size_t); int __getlogin_r_chk(char *, size_t, size_t); int __ttyname_r_chk(int, char *, size_t, size_t);

int __xstat(int, const char *, void *); int __lxstat(int, const char *, void *); int __fxstat(int, int, void *); int __fxstatat(int, int, const char *, void *, int);
int __xstat64(int, const char *, void *); int __lxstat64(int, const char *, void *); int __fxstat64(int, int, void *); int __fxstatat64(int, int, const char *, void *, int);
int __xmknod(int, const char *, mode_t, void *); int __xmknodat(int, int, const char *, mode_t, void *);
int stat64(const char *, void *); int lstat64(const char *, void *); int fstat64(int, void *); int fstatat64(int, const char *, void *, int);
int statfs64(const char *, void *); int fstatfs64(int, void *); int statvfs64(const char *, void *); int fstatvfs64(int, void *);
int open64(const char *, int, ...); int openat64(int, const char *, int, ...); int creat64(const char *, mode_t); off64_t lseek64(int, off64_t, int); void *mmap64(void *, size_t, int, int, int, off64_t);
ssize_t pread64(int, void *, size_t, off64_t); ssize_t pwrite64(int, const void *, size_t, off64_t); ssize_t sendfile64(int, int, off64_t *, size_t); int lockf64(int, int, off64_t);
int truncate64(const char *, off64_t); int ftruncate64(int, off64_t); int posix_fadvise64(int, off64_t, off64_t, int); int posix_fallocate64(int, off64_t, off64_t); int mkstemp64(char *);
FILE *fopen64(const char *, const char *); FILE *freopen64(const char *, const char *, FILE *); FILE *tmpfile64(void); int fseeko64(FILE *, off64_t, int); off64_t ftello64(FILE *); int fgetpos64(FILE *, void *); int fsetpos64(FILE *, const void *);
void *readdir64(DIR *); int readdir64_r(DIR *, void *, void **); int alphasort64(const void **, const void **); int scandir64(const char *, void ***, int (*)(const void *), int (*)(const void **, const void **));
int ftw64(const char *, int (*)(const char *, const void *, int), int); int nftw64(const char *, int (*)(const char *, const void *, int, void *), int, int); int glob64(const char *, int, int (*)(const char *, int), void *); void globfree64(void *);
int getrlimit64(int, void *); int setrlimit64(int, const void *);

int backtrace(void **, int); char **backtrace_symbols(void *const *, int); void backtrace_symbols_fd(void *const *, int, int); void error(int, int, const char *, ...); const char *gnu_get_libc_version(void);
int ioctl(int, unsigned long, ...); void __assert_fail(const char *, const char *, unsigned int, const char *) __attribute__((noreturn)); char *strerror_r(int, char *, size_t); char *getwd(char *); int bindresvport(int, void *);
int random_r(void *, int32_t *); int srandom_r(unsigned int, void *); int initstate_r(unsigned int, char *, size_t, void *); int setstate_r(char *, void *);
int drand48_r(void *, double *); int erand48_r(unsigned short *, void *, double *); int lrand48_r(void *, long *); int nrand48_r(unsigned short *, void *, long *); int mrand48_r(void *, long *); int jrand48_r(unsigned short *, void *, long *);
int srand48_r(long, void *); int seed48_r(unsigned short *, void *); int lcong48_r(unsigned short *, void *);
int getgrent_r(void *, char *, size_t, void **); int getpwent_r(void *, char *, size_t, void **); int getservent_r(void *, char *, size_t, void **); int getutent_r(void *, void **);
int getprotoent_r(void *, char *, size_t, void **); int getprotobyname_r(const char *, void *, char *, size_t, void **); int getprotobynumber_r(int, void *, char *, size_t, void **);
void login(const void *); int logout(const char *); void logwtmp(const char *, const char *, const char *);
int feenableexcept(int); int fedisableexcept(int); int fegetexcept(void);
double gamma(double); float gammaf(float); long double gammal(long double); long double dreml(long double, long double); long double scalbl(long double, long double); long double significandl(long double);
long double j0l(long double); long double j1l(long double); long double jnl(int, long double); long double y0l(long double); long double y1l(long double); long double ynl(int, long double);
""", "runtime": """
int __cxa_atexit(void (*)(void *), void *, void *); void __cxa_finalize(void *); void __stack_chk_fail(void) __attribute__((noreturn));
void *__dynamic_cast(const void *, const void *, const void *, long); void *__cxa_get_globals(void); void *__cxa_get_globals_fast(void);
void *__cxa_allocate_dependent_exception(void); void __cxa_free_dependent_exception(void *);
"""}
# Where musl declares a name in its own way and the Standard Base says how the system has it.
BASE_WINS = {"ioctl", "strerror_r", "__assert_fail"}
# In no table: the check found them declared another way, with a different width, number of
# parameters or end, and nothing here says which of the two a given system has.
APART = {
    "linux": {"__fpurge": "gives a number in musl and nothing in glibc"},
    "runtime": {},
    "windows": {
        "wctrans": "its result is a pointer in musl and 16 bits there", "towctrans": "takes what wctrans gives",
        "RtlFreeHeap": "a result of 32 bits or of 8", "FatalExit": "whether it returns", "RtlRestoreContext": "whether it returns", "RpcRaiseException": "whether it returns",
        "K32GetWsChangesEx": "the size by value or by address", "GetDeviceID": "two functions of this name",
        "PathUnquoteSpacesA": "gives a number or nothing", "PathUnquoteSpacesW": "gives a number or nothing",
        # These in headers `--check` does not read, for it would take a quarter of an hour: all 587 that name a function of the
        # table were read once by libclang, 2026-12-25, and know 11 869 of its rows.
        "IPsecSaContextUpdate0": "flags of 32 bits or of 64", "SpoolerFindFirstPrinterChangeNotification": "six parameters or eight",
        **dict.fromkeys(("LsnEqual", "LsnGreater", "LsnLess", "LsnNull"), "a result of 8 bits or of 32"),
        **dict.fromkeys(("NetAccessAdd", "NetAccessEnum", "NetAccessGetInfo", "NetAccessSetInfo"), "numbers of 16 bits or of 32"),
    },
}


def fetched(name):
    """The folder with a source, downloaded once and held to its hash."""
    folder = f"{KEPT}/{name}"
    os.makedirs(folder, exist_ok=True)
    for url, digest in SOURCES[name][2]:
        path = f"{folder}/{os.path.basename(url)}"
        if not os.path.exists(path):
            for at in (url, MIRRORS.get(url)):
                try:
                    data = urllib.request.urlopen(at, timeout=60).read()
                    break
                except OSError as e:
                    print(f"{at}: {e}", file=sys.stderr)
            else:
                sys.exit(f"{url} cannot be read")
            open(path, "wb").write(data)
        data = open(path, "rb").read()
        if hashlib.sha256(data).hexdigest() != digest:
            sys.exit(f"{path} is not the file named here: {hashlib.sha256(data).hexdigest()}")
        if path.endswith((".tar.gz", ".crate")):
            tarfile.open(fileobj=io.BytesIO(data)).extractall(folder, filter="data")
    return folder


def musl(windows):
    """musl's headers as `make install` lays them out for x86-64; with Windows' widths where asked."""
    root = f"{fetched('musl')}/musl-1.2.6"
    out = f"{KEPT}/musl-{'windows' if windows else 'linux'}"
    os.makedirs(f"{out}/bits", exist_ok=True)
    arch = open(f"{root}/arch/x86_64/bits/alltypes.h.in").read()
    if windows:
        # The C standard leaves these to the system: a `long` of 32 bits cannot hold a size there.
        arch = re.sub(r"^#define (_Addr|_Int64|_Reg) long$", r"#define \1 long long", arch, flags=re.M).replace("TYPEDEF int wchar_t;", "TYPEDEF unsigned short wchar_t;")
    text = subprocess.run(["sed", "-f", f"{root}/tools/mkalltypes.sed"], input=arch + open(f"{root}/include/alltypes.h.in").read(), capture_output=True, text=True, check=True).stdout
    # musl's thread is a pointer for C and, as every other library's, an `unsigned long` for C++.
    text = text.replace("#ifdef __cplusplus", "#if 1")
    open(f"{out}/threads.h", "w").write(open(f"{root}/include/threads.h").read().replace("typedef struct __pthread *thrd_t;", "typedef unsigned long thrd_t;"))
    if windows:
        text = text.replace("typedef unsigned wint_t;", "typedef unsigned short wint_t;").replace("typedef unsigned long wctype_t;", "typedef unsigned short wctype_t;")
    open(f"{out}/bits/alltypes.h", "w").write(text)
    calls = open(f"{root}/arch/x86_64/bits/syscall.h.in").read()
    open(f"{out}/bits/syscall.h", "w").write(calls + re.sub(r"__NR_", "SYS_", "\n".join(re.findall(r"^#define __NR_.*", calls, re.M))))
    return [out, f"{root}/arch/x86_64", f"{root}/arch/generic", f"{root}/include"]


# The headers of the C standard whose functions a Windows C library has under the same names.
STANDARD = "ctype.h fenv.h inttypes.h locale.h math.h signal.h stdio.h stdlib.h string.h time.h wchar.h wctype.h".split()


def jobs(which):
    """(headers read at once, target and settings, which files' functions count) for each look at a source."""
    if which == "runtime":
        folder = fetched("llvm")
        return [(["cxxabi.h", "unwind.h"], ["-x", "c++", "--target=x86_64-linux-gnu", *isystem([folder, *musl(False)])], ("cxxabi.h", "unwind.h", "unwind_itanium.h"))]
    dirs = musl(which == "windows")
    if which == "windows":
        return [([h], [f"--target={PE}", "-std=c99", "-D__STRICT_ANSI__", *isystem(dirs)], None) for h in STANDARD]
    all_of_them = sorted(os.path.relpath(p, dirs[-1]) for p in glob.glob(f"{dirs[-1]}/**/*.h", recursive=True) if "/bits/" not in p)
    # gnu99 where more than ISO C is asked for: with a later standard musl says `_Noreturn`, which its reader does not show.
    settings = [["-std=c99", "-D__STRICT_ANSI__"], *(["-std=gnu99", d] for d in ("-D_GNU_SOURCE", "-D_XOPEN_SOURCE=700", "-D_BSD_SOURCE"))]
    return [([h], ["--target=x86_64-linux-gnu", *s, *isystem(dirs)], None) for h in all_of_them for s in settings]


def isystem(dirs):
    return ["-nostdinc", "-nobuiltininc", *(a for d in dirs for a in ("-isystem", d))]


def letter(cindex, t):
    k = cindex.TypeKind
    t = t.get_canonical()
    if t.kind in (k.POINTER, k.FUNCTIONPROTO, k.FUNCTIONNOPROTO, k.CONSTANTARRAY, k.INCOMPLETEARRAY, k.BLOCKPOINTER, k.NULLPTR):
        return "p"
    if t.kind == k.VOID:
        return "v"
    if t.kind in (k.FLOAT, k.DOUBLE, k.LONGDOUBLE):
        return {k.FLOAT: "f", k.DOUBLE: "g", k.LONGDOUBLE: "x"}[t.kind]
    signed = {k.CHAR_S, k.SCHAR, k.SHORT, k.INT, k.LONG, k.LONGLONG, k.WCHAR}
    unsigned = {k.BOOL, k.UCHAR, k.CHAR_U, k.USHORT, k.UINT, k.ULONG, k.ULONGLONG, k.CHAR16, k.CHAR32}
    if t.kind == k.ENUM:
        t = t.get_declaration().enum_type.get_canonical()
    at = {1: "b", 2: "w", 4: "d", 8: "q"}.get(t.get_size())
    return at if t.kind in signed and at else at.upper() if t.kind in unsigned and at else None


def declared(job):
    """(symbol, line or None) of each function some headers declare under one setting; None where they cannot be read."""
    import clang.cindex as cindex
    headers, args, counted = job
    text = "".join(f"#include <{h}>\n" for h in headers) if isinstance(headers, list) else headers
    try:
        tu = cindex.Index.create().parse("a.c", args=args, unsaved_files=[("a.c", text)])
    except cindex.TranslationUnitLoadError:
        return None
    if any(d.severity >= 3 for d in tu.diagnostics):
        return None
    out = []
    # C++ headers put their C functions in a namespace and in `extern "C"`.
    inside = (cindex.CursorKind.NAMESPACE, cindex.CursorKind.LINKAGE_SPEC, cindex.CursorKind.UNEXPOSED_DECL)

    def functions(cursor):
        for c in cursor.get_children():
            if c.kind in inside:
                yield from functions(c)
            elif counted is None or c.mangled_name == c.spelling and os.path.basename(str(c.location.file)) in counted:
                yield c

    for c in functions(tu.cursor):
        if c.kind != cindex.CursorKind.FUNCTION_DECL or c.storage_class == cindex.StorageClass.STATIC or c.is_definition():
            continue
        t = c.type.get_canonical()
        if t.kind != cindex.TypeKind.FUNCTIONPROTO:
            continue
        ret, params = letter(cindex, t.get_result()), [letter(cindex, a) for a in c.type.argument_types()]
        noreturn = "noreturn" in c.type.spelling
        line = None if ret is None or None in params or "v" in params else "".join(params) + "." * t.is_function_variadic() + ">" + ret + "!" * noreturn
        out.append((c.mangled_name, line))
    return out


def windows_sys():
    """{symbol: lines} of each function of the crate, on x86-64."""
    root = f"{fetched('windows-sys')}/windows-sys-0.61.2/src"
    plain = {"i8": "b", "u8": "B", "bool": "B", "i16": "w", "u16": "W", "i32": "d", "u32": "D", "i64": "q", "u64": "Q", "isize": "q", "usize": "Q", "f32": "f", "f64": "g"}
    texts = {p: open(p, encoding="utf-8").read() for p in sorted(glob.glob(f"{root}/**/*.rs", recursive=True))}
    named = collections.defaultdict(set)
    here = lambda cfgs: "target_arch" not in cfgs or "x86_64" in cfgs
    for text in texts.values():
        for cfgs, kind, name, is_, member, alone in re.findall(r"((?:#\[[^\n]*\n)*)pub (type|struct|union) (\w+)(?: = (.*);| \{\n    pub \w+: (.*),\n(\})?)?", text):
            if here(cfgs):
                # A structure of one member that is no float is passed and returned as the member is.
                named[name].add((is_, "") if kind == "type" else (member, "fg") if kind == "struct" and alone else None)

    def of(t, depth=0):
        t = t.strip().replace("* ", "*")
        if t.startswith(("*const", "*mut", "Option<", "core::option::Option<", "&")) or "extern " in t:
            return "p"
        name = t.split("::")[-1].strip()
        if name in plain:
            return plain[name]
        known = set()
        for d in named.get(name, {None}):
            is_ = of(d[0], depth + 1) if d and depth < 9 else None
            known.add(None if is_ and is_ in d[1] else is_)
        return known.pop() if len(known) == 1 else None

    def functions(kernel):
        out = collections.defaultdict(set)
        for path, text in texts.items():
            if ("/Wdk/" in path) != kernel:
                continue
            for cfgs, name, params, ret in re.findall(r'((?:#\[cfg[^\n]*\n)*)windows_link::link!\("[^"]*" "(?:system|C)" (?:"[^"]*" )?fn (\w+)\((.*?)\)(?: -> ([^;]*?))?\);', text):
                if not here(cfgs):
                    continue
                types = [p.split(" : ", 1) for p in re.split(r", (?=(?:r#)?\w+ : |\.\.\.)", params)] if params else []
                letters = [of(p[1]) for p in types if len(p) == 2]
                ends = ret == "!"
                result = "v" if not ret or ends else of(ret)
                variadic = "." * any(len(p) == 1 for p in types)
                out[name].add(None if result is None or None in letters else "".join(letters) + variadic + ">" + result + "!" * ends)
        return out

    # The driver kit declares 145 functions of one library again, with a driver's type of result: a program's own come first.
    return {**functions(True), **functions(False)}


def collect(which):
    said, sources = collections.defaultdict(set), jobs(which)
    unread, read = set(), set()
    with concurrent.futures.ProcessPoolExecutor(4) as ex:
        for job, rows in zip(sources, ex.map(declared, sources, chunksize=4)):
            (unread if rows is None else read).update(job[0])
            for symbol, line in rows or []:
                # A `long double` is 64 bits for one Windows compiler and 80 for another.
                said[symbol].add(None if which == "windows" and line and "x" in line else line)
    if which == "windows":
        said = {**said, **windows_sys()}
    if which in LSB:
        rows = declared((TYPES + LSB[which], ["--target=x86_64-linux-gnu", "-ffreestanding"], None))
        if rows is None:
            sys.exit("what is written by hand is no C")
        both = sorted({s for s, _ in rows if s in said} - BASE_WINS)
        if both:
            sys.exit(f"written by hand and declared by a source: {both}")
        for symbol, line in rows:
            if symbol in BASE_WINS:
                said[symbol].clear()
            said[symbol].add(line)
    kept = {s: next(iter(ls)) for s, ls in said.items() if len(ls) == 1 and None not in ls and s not in APART.get(which, {})}
    aggregate = sorted(s for s, ls in said.items() if None in ls)
    differ = sorted(s for s, ls in said.items() if None not in ls and len(ls) > 1)
    return kept, aggregate, differ, sorted(unread - read)


CHECK = r"""
template <int N> struct Text { char s[N]; };
template <class T> constexpr char letter() {
    if constexpr (__is_same(T, void)) return 'v';
    else if constexpr (__is_same(T, float) || __is_same(T, _Float32)) return 'f';
    else if constexpr (__is_same(T, double) || __is_same(T, _Float64) || __is_same(T, _Float32x)) return 'g';
    else if constexpr (__is_same(T, long double) || __is_same(T, _Float64x)) return 'x';
    else if constexpr (__is_same(T, __float128) || __is_same(T, _Float128)) return '?';
    else if constexpr (__is_pointer(T) || __is_same(T, decltype(nullptr))) return 'p';
#ifdef _WIN32  // LARGE_INTEGER: eight bytes travel in one register there, whatever they are of
    else if constexpr ((__is_class(T) || __is_union(T)) && sizeof(T) == 8) return 'q';
#endif
    else if constexpr (__is_class(T) || __is_union(T)) return '?';
    else if constexpr (__is_enum(T)) return letter<__underlying_type(T)>();
    else {
        constexpr bool negative = T(-1) < T(0);
        constexpr int at = sizeof(T) == 1 ? 0 : sizeof(T) == 2 ? 1 : sizeof(T) == 4 ? 2 : sizeof(T) == 8 ? 3 : 4;
        return (negative ? "bwdq?" : "BWDQ?")[at];
    }
}
template <class R, class... P> constexpr Text<sizeof...(P) + 4> said(R (*)(P...), bool stays) {
    return {{letter<P>()..., '>', letter<R>(), stays ? '!' : ' ', 0}};
}
template <class R, class... P> constexpr Text<sizeof...(P) + 5> said(R (*)(P..., ...), bool stays) {
    return {{letter<P>()..., '.', '>', letter<R>(), stays ? '!' : ' ', 0}};
}
#define ROW(N, F) extern "C" { __attribute__((used)) extern constexpr auto row_##N = said(&::F, __builtin_has_attribute(::F, noreturn)); \
    __attribute__((used)) void *const symbol_##N = (void *)&::F; }
"""


# What the check reads instead: the headers installed here, under every setting that changes what one of them declares.
SETTINGS = {
    "linux": [[], ["-D_GNU_SOURCE"], ["-D_GNU_SOURCE", *FORTIFY], ["-std=c99"], ["-std=c23"], ["-std=c99", "-D_POSIX_C_SOURCE=200809L"],
              ["-std=c99", "-D_XOPEN_SOURCE=700"], ["-std=c99", "-D_XOPEN_SOURCE=500", *FORTIFY], ["-D_GNU_SOURCE", "-D_FILE_OFFSET_BITS=64"]],
    "runtime": [["-x", "c++"]],
    "windows": [[], ["-D__USE_MINGW_ANSI_STDIO=0"], ["-D_UCRT"], ["-DUNICODE", "-D_UNICODE"]],
}
# How much of a table those headers know, at least: less, and it is the check that is broken.
KNOWN = {"linux": 0.8, "runtime": 0.5, "windows": 0.35}


def headers(which):
    """The headers of the library's own package; the ones a program does not include by itself are read through those."""
    if which == "runtime":
        return ["cxxabi.h", "unwind.h"]
    if which == "linux":
        listed = subprocess.run(["pacman", "-Qlq", "glibc"], capture_output=True, text=True).stdout.split() or glob.glob("/usr/include/*.h") + glob.glob("/usr/include/sys/*.h")
        return sorted(h[len("/usr/include/"):] for h in listed if re.fullmatch(r"/usr/include/(?:sys/|arpa/|net/|netinet/)?[\w-]+\.h", h))
    root = f"/usr/{PE}/include/"
    crt = "assert conio ctype direct dirent errno fcntl fenv float inttypes io locale malloc math mbstring memory process search setjmp share signal stdio stdlib string sys/stat sys/timeb sys/types sys/utime tchar time unistd utime wchar wctype corecrt_startup".split()
    return [f"{h}.h" for h in crt + WINDOWS if os.path.exists(f"{root}{h}.h")]


# Beside the C runtime's own headers: what a program that includes windows.h, and the few that go with it, calls.
WINDOWS = """windows winsock2 ws2tcpip iphlpapi psapi tlhelp32 dbghelp shellapi shlobj shlwapi commctrl commdlg ole2 oleauto objbase
 combaseapi wininet winhttp wincrypt bcrypt ncrypt setupapi userenv wtsapi32 mmsystem timeapi winsvc winver lmcons lm uxtheme dwmapi
 powrprof xinput dsound ddraw d3d9 d3d11 dxgi winternl ntsecapi sddl aclapi winspool imm richedit hidsdi""".split()


def by_gxx(which, setting, names):
    """symbol -> line, as g++ has them, for every one of `names` it knows and can deduce."""
    windows = which == "windows"
    cxx = [f"{PE}-g++"] if windows else ["g++"]
    setting = [s.replace("c99", "c++17").replace("c23", "c++23") if s.startswith("-std") else s for s in setting]
    if not any(s.startswith("-std") for s in setting):
        setting = [*setting, "-std=gnu++20"]
    if windows and "-D_WIN32_WINNT=0x0A00" not in setting:
        setting = [*setting, "-D_WIN32_WINNT=0x0A00"]
    include = (["winsock2.h", "windows.h"] if windows else []) + headers(which)
    own = [] if which == "runtime" else ["-nostdinc++"]  # the C headers, and not what C++ puts before them
    base = [*cxx, *setting, *own, "-w", "-fpermissive", "-fmax-errors=0", "-S", "-o", "-", "-x", "c++"]
    with tempfile.TemporaryDirectory() as tmp:
        path = f"{tmp}/a.cc"

        def run(headers_, rows):
            top = "".join(f"#include <{h}>\n" for h in headers_) + ("using namespace __cxxabiv1;\n" if which == "runtime" else "") + CHECK
            open(path, "w").write(top + "".join(f"ROW({n}, {name})\n" for n, name in rows))
            p = subprocess.run([*base, path], capture_output=True, text=True, env=ENV)
            # A row is blamed where the macro it expands is: every line of it named is one.
            at = {int(m) - top.count("\n") for m in re.findall(r"a\.cc:(\d+):\d+: ", p.stderr)}
            return p, at

        good = include
        while True:  # a header that is no C++, or not beside the others, is left out of the check and said
            open(path, "w").write("".join(f"#include <{h}>\n" for h in good))
            p = subprocess.run([*cxx, *setting, *own, "-w", "-fpermissive", "-fsyntax-only", path], capture_output=True, text=True, env=ENV)
            if p.returncode == 0:
                break
            blamed = {int(n) for n in re.findall(r"a\.cc:(\d+)[:,]", p.stderr)}
            if not blamed:
                sys.exit(f"{which} {setting}: {p.stderr[-400:]}")
            good = [h for n, h in enumerate(good, 1) if n not in blamed]
        # A name the text of the headers does not hold is not asked about: g++ would look for one like it, for each of thousands.
        text = subprocess.run([*cxx, *setting, *own, "-w", "-E", "-P", path], capture_output=True, text=True, env=ENV).stdout
        there = set(re.findall(r"\w+", text))
        rows = [(n, name) for n, name in enumerate(names) if name in there]
        for _ in range(6):
            p, bad = run(good, rows)
            if p.returncode == 0:
                break
            rows = [r for i, r in enumerate(rows, 1) if i not in bad]
        else:
            sys.exit(f"{which} {setting}: g++ still refuses: {p.stderr[-600:]}")
    text = {n: "".join(chr(int(b)) for b in re.findall(r"\.byte\s+(\d+)", body)) for n, body in re.findall(r"^_?row_(\d+):\n((?:\s+\.byte\s+\d+\n)+)", p.stdout, re.M)}
    symbol = dict(re.findall(r"^_?symbol_(\d+):\n\s*\.quad\s+(\S+)", p.stdout, re.M))
    return {symbol[n]: t.strip("\0 ") for n, t in text.items() if n in symbol}, len(include) - len(good)


def read(which):
    return dict(l.rstrip("\n").split("\t") for l in open(f"{OUT}/{which}.txt") if not l.startswith("#"))


def shape(line):
    """What decides where a value goes and how much of it counts: its class and width, a pointer as the number it is.

    Two honest sources differ in the rest. An enumeration is an `int` for the system's own compiler and unsigned for
    g++, and a handle that is a pointer in one header is a number in another."""
    return line.translate(str.maketrans("BWDQp", "bwdqq"))


def plant(line, n):
    """The same line with one thing of it wrong: a width or a class, a parameter more, one less, the result, its end."""
    params, ret = line.split(">")
    other = {"p": "d", "d": "p", "D": "p", "q": "d", "Q": "d", "g": "f", "f": "g"}
    ways = [params[:-1] + ">" + ret if params else "d>" + ret, params + "d>" + ret if "." not in params else params[:-1] + ">" + ret,
            params + ">" + other.get(ret[0], "p") + ret[1:], "".join(other.get(c, "p") if i == 0 and c != "." else c for i, c in enumerate(params)) + ">" + ret,
            params + ">" + (ret[:-1] if ret.endswith("!") else ret + "!")]
    wrong = ways[n % len(ways)]
    return wrong if wrong != line else params + ">" + (ret[:-1] if ret.endswith("!") else ret + "!")


def check(calibrate):
    failed = False
    for which in SETTINGS:
        table = read(which)
        names = [n for n in table if re.fullmatch(r"\w+", n)]
        with concurrent.futures.ThreadPoolExecutor(3) as ex:
            answers = list(ex.map(lambda s: by_gxx(which, s, names), SETTINGS[which]))
        held = {n: (plant(l, i) if calibrate else l) for i, (n, l) in enumerate(table.items())}
        seen, wrong, close = set(), {}, {}
        for said, _ in answers:
            for symbol, line in said.items():
                if symbol in held:
                    seen.add(symbol)
                    if line != held[symbol]:
                        (close if shape(line) == shape(held[symbol]) else wrong)[symbol] = (held[symbol], line)
        left = sorted(set(table) - seen)
        print(f"{which}: headers left out by setting {[n for _, n in answers]}")
        print(f"{which}: {len(table)} rows, {len(seen)} compared with g++, {len(wrong)} differ, {len(set(close) - set(wrong))} only in a sign or a handle's type, {len(left)} it could not be asked of: {' '.join(left[:8])}")
        if calibrate:
            missed = sorted(seen - set(wrong))
            print(f"  planted {len(seen)}, found {len(wrong)}, missed {missed[:8]}")
            failed |= bool(missed) or not seen
        else:
            for s, (ours, theirs) in [*sorted(wrong.items())[:20], *(sorted(close.items()) if which != "windows" else [])]:
                print(f"  {s}: the table says {ours}, g++ {theirs}")
            failed |= bool(wrong) or len(seen) < KNOWN[which] * len(table)
    sys.exit(failed)


def origin(which):
    """The lines above the rows: what they were made from, and what they hold."""
    said = "".join(f"# From {what}: {files[0][0]}{' and the files beside it' if len(files) > 1 else ''}\n# (SHA-256 {files[0][1]}). Licence: {licence}.\n"
                   for what, licence, files in (SOURCES[s] for s in MADE_OF[which]))
    hand = {"linux": "# What musl does not have is written by hand from the Linux Standard Base 5.0, see the script.\n",
            "runtime": "# What is in none of these headers is written by hand from the Linux Standard Base 5.0 and libc++abi's sources, see the script.\n",
            "windows": "# Of musl only what ISO C has, with the widths of Windows.\n"}[which]
    return ("# Written by scripts/library_prototypes.py, which says what a letter means.\n" + said + hand
            + "# Names and types only: which function, and the class and width of what it takes and gives. No text of a source is here.\n"
            + "# The notices of these licences are in signatures/NOTICE.\n")


def write():
    os.makedirs(OUT, exist_ok=True)
    for which in SETTINGS:
        kept, aggregate, differ, unread = collect(which)
        open(f"{OUT}/{which}.txt", "w").write(origin(which) + "".join(f"{s}\t{l}\n" for s, l in sorted(kept.items(), key=lambda k: k[0].encode())))
        print(f"{which}: {len(kept)} written; left out {len(aggregate)} that pass a structure or a type of no letter, {len(differ)} declared two ways ({' '.join(differ[:9])}); headers not read {unread}")


if __name__ == "__main__":
    if "--check" in sys.argv or "--calibrate" in sys.argv:
        check("--calibrate" in sys.argv)
    write()
