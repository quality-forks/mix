#include "linux-derivation-builder.hh"
#include "unix-derivation-builder-impl.hh"
#include "chroot-derivation-builder.hh"
#include "chroot-linux-derivation-builder.hh"

#include "store-config-private.hh"

#include "nix/store/globals.hh"
#include "nix/store/personality.hh"
#include "nix/store/filetransfer.hh"
#include "nix/store/builtins.hh"
#include "unix/build/child-impl.hh"
#include "nix/util/config-global.hh"
#include "nix/util/environment-variables.hh"
#include "nix/util/processes.hh"
#include "nix/util/cgroup.hh"
#include "nix/util/linux-namespaces.hh"
#include "nix/util/file-system-at.hh"
#include "nix/util/os-filename.hh"
#include "nix/util/logging.hh"
#include "nix/util/serialise.hh"
#include "linux/fchmodat2-compat.hh"
#include "nix/util/system-error.hh"
#include "sandbox-helper.hh"

#include <algorithm>
#include <array>
#include <map>
#include <mutex>
#include <ranges>
#include <string_view>
#include <cassert>
#include <cstdint>
#include <atomic>
#include <thread>

#include <fcntl.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <sys/mman.h>
#include <sched.h>
#include <sys/param.h>
#include <sys/mount.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/file.h>
#include <grp.h>

#if HAVE_SECCOMP
#  include <seccomp.h>
#endif

#define pivot_root(new_root, put_old) (syscall(SYS_pivot_root, new_root, put_old))

/* Polyfill for musl that doesn't have the syscall wrappers. */

#if !HAVE_OPEN_TREE

#  ifndef OPEN_TREE_CLONE
#    define OPEN_TREE_CLONE 1
#  endif

#  ifndef OPEN_TREE_CLOEXEC
#    define OPEN_TREE_CLOEXEC O_CLOEXEC
#  endif

static int open_tree(int dirfd, const char * filename, unsigned int flags)
{
    return ::syscall(__NR_open_tree, dirfd, filename, flags);
}

#endif

#if !HAVE_MOVE_MOUNT

#  ifndef MOVE_MOUNT_F_EMPTY_PATH
#    define MOVE_MOUNT_F_EMPTY_PATH 0x00000004
#  endif

#  ifndef MOVE_MOUNT_T_EMPTY_PATH
#    define MOVE_MOUNT_T_EMPTY_PATH 0x00000040
#  endif

static int move_mount(int sourceDirFd, const char * source, int destDirFd, const char * dest, unsigned int flags)
{
    return ::syscall(__NR_move_mount, sourceDirFd, source, destDirFd, dest, flags);
}

#endif

#if !HAVE_MOUNT_SETATTR

/* version 0 struct is all there is as of 7.3 */
struct mount_attr
{
    uint64_t attr_set;
    uint64_t attr_clr;
    uint64_t propagation;
    uint64_t userns_fd;
};

static int mount_setattr(int dirfd, const char * path, unsigned int flags, struct mount_attr * uattr, size_t usize)
{
    return ::syscall(__NR_mount_setattr, dirfd, path, flags, uattr, usize);
}

#  ifndef MOUNT_ATTR_RDONLY
#    define MOUNT_ATTR_RDONLY 0x00000001
#  endif

#  ifndef MOUNT_ATTR_NOSUID
#    define MOUNT_ATTR_NOSUID 0x00000002
#  endif

#endif

#ifndef MOUNT_ATTR_IDMAP
#  define MOUNT_ATTR_IDMAP 0x00100000
#endif

#ifndef FSCONFIG_SET_FD
#  define FSCONFIG_SET_FD 5
#endif

#if !HAVE_FSMOUNT

#  define FSOPEN_CLOEXEC 0x00000001
#  define FSCONFIG_SET_STRING 1
#  define FSCONFIG_CMD_CREATE 6
#  define FSMOUNT_CLOEXEC 0x00000001

#  ifndef MOUNT_ATTR_RDONLY
#    define MOUNT_ATTR_RDONLY 0x00000001
#    define MOUNT_ATTR_NOSUID 0x00000002
#    define MOUNT_ATTR_NODEV 0x00000004
#  endif

static int fsopen(const char * fsName, unsigned int flags)
{
    return ::syscall(__NR_fsopen, fsName, flags);
}

static int fsconfig(int fd, unsigned int cmd, const char * key, const void * value, int aux)
{
    return ::syscall(__NR_fsconfig, fd, cmd, key, value, aux);
}

static int fsmount(int fd, unsigned int flags, unsigned int attrFlags)
{
    return ::syscall(__NR_fsmount, fd, flags, attrFlags);
}

#endif

namespace nix {

void setupSeccomp(bool filterSyscalls, bool allowNewPrivileges)
{
    if (!filterSyscalls)
        return;

#if HAVE_SECCOMP
    scmp_filter_ctx ctx;

    if (!(ctx = seccomp_init(SCMP_ACT_ALLOW)))
        throw SysError("unable to initialize seccomp mode 2");

    Finally cleanup([&]() { seccomp_release(ctx); });

    constexpr std::string_view nativeSystem = NIX_LOCAL_SYSTEM;

    if (nativeSystem == "x86_64-linux" && seccomp_arch_add(ctx, SCMP_ARCH_X86) != 0)
        throw SysError("unable to add 32-bit seccomp architecture");

    if (nativeSystem == "x86_64-linux" && seccomp_arch_add(ctx, SCMP_ARCH_X32) != 0)
        throw SysError("unable to add X32 seccomp architecture");

    if (nativeSystem == "aarch64-linux" && seccomp_arch_add(ctx, SCMP_ARCH_ARM) != 0)
        printError(
            "unable to add ARM seccomp architecture; this may result in spurious build failures if running 32-bit ARM processes");

    if (nativeSystem == "mips64-linux" && seccomp_arch_add(ctx, SCMP_ARCH_MIPS) != 0)
        printError("unable to add mips seccomp architecture");

    if (nativeSystem == "mips64-linux" && seccomp_arch_add(ctx, SCMP_ARCH_MIPS64N32) != 0)
        printError("unable to add mips64-*abin32 seccomp architecture");

    if (nativeSystem == "mips64el-linux" && seccomp_arch_add(ctx, SCMP_ARCH_MIPSEL) != 0)
        printError("unable to add mipsel seccomp architecture");

    if (nativeSystem == "mips64el-linux" && seccomp_arch_add(ctx, SCMP_ARCH_MIPSEL64N32) != 0)
        printError("unable to add mips64el-*abin32 seccomp architecture");

    /* Prevent builders from creating setuid/setgid binaries. */
    for (int perm : {S_ISUID, S_ISGID}) {
        if (seccomp_rule_add(
                ctx,
                SCMP_ACT_ERRNO(EPERM),
                SCMP_SYS(chmod),
                1,
                SCMP_A1(SCMP_CMP_MASKED_EQ, (scmp_datum_t) perm, (scmp_datum_t) perm))
            != 0)
            throw SysError("unable to add seccomp rule");

        if (seccomp_rule_add(
                ctx,
                SCMP_ACT_ERRNO(EPERM),
                SCMP_SYS(fchmod),
                1,
                SCMP_A1(SCMP_CMP_MASKED_EQ, (scmp_datum_t) perm, (scmp_datum_t) perm))
            != 0)
            throw SysError("unable to add seccomp rule");

        if (seccomp_rule_add(
                ctx,
                SCMP_ACT_ERRNO(EPERM),
                SCMP_SYS(fchmodat),
                1,
                SCMP_A2(SCMP_CMP_MASKED_EQ, (scmp_datum_t) perm, (scmp_datum_t) perm))
            != 0)
            throw SysError("unable to add seccomp rule");

        if (seccomp_rule_add(
                ctx,
                SCMP_ACT_ERRNO(EPERM),
                NIX_SYSCALL_FCHMODAT2,
                1,
                SCMP_A2(SCMP_CMP_MASKED_EQ, (scmp_datum_t) perm, (scmp_datum_t) perm))
            != 0)
            throw SysError("unable to add seccomp rule");
    }

    /* Prevent builders from using EAs or ACLs. Not all filesystems
       support these, and they're not allowed in the Nix store because
       they're not representable in the NAR serialisation. */
    if (seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOTSUP), SCMP_SYS(listxattr), 0) != 0
        || seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOTSUP), SCMP_SYS(llistxattr), 0) != 0
        || seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOTSUP), SCMP_SYS(flistxattr), 0) != 0
        || seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOTSUP), SCMP_SYS(getxattr), 0) != 0
        || seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOTSUP), SCMP_SYS(lgetxattr), 0) != 0
        || seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOTSUP), SCMP_SYS(fgetxattr), 0) != 0
        || seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOTSUP), SCMP_SYS(setxattr), 0) != 0
        || seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOTSUP), SCMP_SYS(lsetxattr), 0) != 0
        || seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOTSUP), SCMP_SYS(fsetxattr), 0) != 0)
        throw SysError("unable to add seccomp rule");

    if (seccomp_attr_set(ctx, SCMP_FLTATR_CTL_NNP, allowNewPrivileges ? 0 : 1) != 0)
        throw SysError("unable to set 'no new privileges' seccomp attribute");

    if (seccomp_load(ctx) != 0)
        throw SysError("unable to load seccomp BPF program");
#else
    throw Error(
        "seccomp is not supported on this platform; "
        "you can bypass this error by setting the option 'filter-syscalls' to false, but note that untrusted builds can then create setuid binaries!");
#endif
}

#if DO_LANDLOCK

/* We are using LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET on best-effort basis. There are no glibc wrappers for now. */

static int landlockCreateRuleset(const ::landlock_ruleset_attr * attr, std::size_t size, std::uint32_t flags)
{
    return ::syscall(__NR_landlock_create_ruleset, attr, size, flags);
}

static int landlockRestrictSelf(Descriptor rulesetFd, std::uint32_t flags)
{
    return ::syscall(__NR_landlock_restrict_self, rulesetFd, flags);
}

static int getLandlockAbiVersion()
{
    int abiVersion = landlockCreateRuleset(nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION);
    return abiVersion;
}

static void setupLandlock()
{
    bool landlockSupportsScopeAbstractUnixSocket = []() {
        int abiVersion = getLandlockAbiVersion();
        if (abiVersion >= 6)
            /* All good, we can use LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET. See
               https://docs.kernel.org/userspace-api/landlock.html#abstract-unix-socket-abi-6 */
            return true;

        if (abiVersion == -1) {
            debug("landlock is not available");
            return false;
        }

        debug("landlock version %d does not support LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET", abiVersion);
        return false;
    }();

    /* Bail out early if landlock is not enabled or LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET wouldn't work.
       TODO: Consider adding more landlock rules for filesystem access as defense-in-depth on top. */
    if (!landlockSupportsScopeAbstractUnixSocket)
        return;

    ::landlock_ruleset_attr attr = {
        /* This prevents multiple FODs from communicating with each other
           via abstract sockets. Note that cooperating processes outside the
           sandbox can still connect to an abstract socket created by the FOD. To
           mitigate that issue entirely we'd still need network namespaces. */
        .scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET,
    };

    /* This better not fail - if the kernel reports a new enough ABI version we
       should treat any errors as fatal from now on. */
    AutoCloseFD rulesetFd = landlockCreateRuleset(&attr, sizeof(attr), 0);
    if (!rulesetFd)
        throw SysError("failed to create a landlock ruleset");

    if (landlockRestrictSelf(rulesetFd.get(), 0) == -1)
        throw SysError("failed to apply landlock");

    debug("applied landlock sandboxing");
}

#endif

static void doBind(
    const std::filesystem::path & source,
    Descriptor chrootRootDirFd,
    const std::filesystem::path & target,
    const std::filesystem::path & chrootRootDirPath,
    bool optional = false,
    bool readOnly = false,
    bool noSuid = false)
{
    /* `target` denotes a relative path inside the chroot directory. All operations happen
        relative to chrootRootDirFd. Bail out if the path is not what we expect. */
    if (target.empty() || target.is_absolute())
        throw Error("invalid path to bind mount in the chroot: %s", PathFmt(target));

    /* Sanity check against insane setups. This would never be passed in
       sandbox paths for dependencies, but the user might specify it in
       extra-sandbox-paths. */
    if (const auto filename = target.filename().native(); filename == "." || filename == "..")
        throw Error("sandbox path to bind mount in the chroot has an invalid filename: %s", PathFmt(target));

    debug("bind mounting %1% to %2%", PathFmt(source), PathFmt(chrootRootDirPath / target));

    /* A trailing slash means the destination must be a directory, which is fine for a
       bind mount but not when we are creating a name. Call this only after walking the
       parents, so a path escaping the chroot is still reported as such. */
    auto requireFilename = [&]() {
        if (!target.has_filename()) {
            assert(target.native().back() == '/'); /* i.e. a trailing slash, given the checks above. */
            throw Error(
                "sandbox path %s has a trailing slash, but its source %s is not a directory",
                PathFmt(chrootRootDirPath / target),
                PathFmt(source));
        }
        return OsFilename::fromPathAsserting(target.filename());
    };

    auto fallbackBindMount = [&](Descriptor sourceFd, Descriptor destFd) {
        auto selfProcSourcePath = std::filesystem::path("/proc/self/fd") / std::to_string(sourceFd);
        auto selfProcDestPath = std::filesystem::path("/proc/self/fd") / std::to_string(destFd);

        if (mount(selfProcSourcePath.c_str(), selfProcDestPath.c_str(), "", MS_BIND | MS_REC, 0) == -1)
            throw SysError(
                "bind mount from %1% (%3%) to %2% (%4%) failed",
                PathFmt(source),
                PathFmt(chrootRootDirPath / target),
                PathFmt(selfProcSourcePath),
                PathFmt(selfProcDestPath));
    };

    auto bindMount = [&](Descriptor sourceFd, Descriptor destFd) {
        static std::atomic_flag openTreeUnsupported{};
        if (openTreeUnsupported.test())
            return fallbackBindMount(sourceFd, destFd);

        AutoCloseFD treeFd =
            ::open_tree(sourceFd, "", OPEN_TREE_CLONE | AT_RECURSIVE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH);

        if (!treeFd) {
            if (errno != ENOSYS)
                throw SysError("opening bind mount source %1%", PathFmt(source));

            /* Cache and try the old fallback via procfs. */
            openTreeUnsupported.test_and_set();
            return fallbackBindMount(sourceFd, destFd);
        }

        /* Change mount attributes only if needed. */
        if (noSuid || readOnly) {
            uint64_t mountFlags = 0;
            if (noSuid)
                mountFlags |= MOUNT_ATTR_NOSUID;
            if (readOnly)
                mountFlags |= MOUNT_ATTR_RDONLY;
            ::mount_attr attrs{.attr_set = mountFlags};

            /* No luck, anything older than Linux 5.12 doesn't get readonly mounts.
               It would be too painful to implement atomically.
               TODO: Establish some sort of kernel minver support policy and make this all
               a fatal error. */
            if (::mount_setattr(treeFd.get(), "", AT_EMPTY_PATH, &attrs, sizeof(attrs)) == -1 && errno != ENOSYS)
                throw SysError("modifying attributes of detached mount %1%", PathFmt(source));
        }

        if (::move_mount(treeFd.get(), "", destFd, "", MOVE_MOUNT_T_EMPTY_PATH | MOVE_MOUNT_F_EMPTY_PATH) == -1)
            throw SysError("bind mount from %1% to %2% failed", PathFmt(source), PathFmt(chrootRootDirPath / target));
    };

    /* TODO: Replace the sucky implementation of createDirs and use that instead. */
    auto createDirsAndOpen =
        [&](const std::filesystem::path & path) -> std::tuple<AutoCloseFD, Descriptor, bool /*isRoot*/> {
        Descriptor parentFd = chrootRootDirFd;
        AutoCloseFD maybeParentFdOwned;
        /* How many directories deep we are. */
        unsigned nestedDirCount = 0;

        for (const auto & p : path) {
            /* Trailing `/`, we don't care. It might matter for symlink resolution, so better skip it.
               Also skip `.` as a no-op. */
            if (p.native().empty() || p.native() == ".")
                continue;

            /* TODO: Add additional validation in config parsing in case the
               user specified a borked `extra-sandbox-paths`. Maybe we should just
               reject `..` components completely? */
            if (p.native() == "..") {
                if (nestedDirCount == 0)
                    throw Error("sandbox path %s escapes the chroot", PathFmt(path));
                --nestedDirCount;
            } else {
                ++nestedDirCount;
            }

            assert(!p.native().starts_with("/")); /* Already check that the path is relative, can't happen. */

            /* No symlinks shall be followed. */
            AutoCloseFD nextComponent = ::openat(parentFd, p.c_str(), O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (!nextComponent) {
                if (errno != ENOENT) /* We might have to create it if it doesn't exist. */
                    throw SysError("creating directory component %s in the sandbox path %s", PathFmt(p), PathFmt(path));

                /* Let the umask restrict the permissions. TODO: Do we want
                   this? We don't handle EEXIST here because that would mean
                   somebody is already racing us. Fail closed. */
                if (::mkdirat(parentFd, p.c_str(), 0777) == -1)
                    throw SysError("creating directory component %s in the sandbox path %s", PathFmt(p), PathFmt(path));

                /* Try again after creating the directory. Should succeed. */
                nextComponent = ::openat(parentFd, p.c_str(), O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (!nextComponent) /* Something is terribly wrong, bail out. */
                    throw SysError("creating directory component %s in the sandbox path %s", PathFmt(p), PathFmt(path));
            }

            /* Proceed to the next iteration. */
            maybeParentFdOwned = std::move(nextComponent);
            parentFd = maybeParentFdOwned.get();
        }

        return {std::move(maybeParentFdOwned), parentFd, nestedDirCount == 0};
    };

    AutoCloseFD sourceFd = ::open(source.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC);

    /* Skip non-existent files source paths if .optional is set. */
    if (!sourceFd) {
        if (optional && (errno == ENOENT || errno == ENOTDIR))
            return;
        else
            throw SysError("getting attributes of path %1%", PathFmt(source));
    }

    auto st = nix::fstat(sourceFd.get());

    if (S_ISDIR(st.st_mode)) {
        auto [maybeDirFdOwned, dirFd, isRoot] = createDirsAndOpen(target);
        /* We must always open a fresh directory - i.e. the path must not resolve to chrootRootDir itself. */
        if (isRoot || !maybeDirFdOwned)
            throw Error("sandbox path %s escapes the chroot", PathFmt(chrootRootDirPath / target));
        assert(maybeDirFdOwned.get() == dirFd); /* See the comment above. */
        bindMount(sourceFd.get(), dirFd);
    } else if (S_ISLNK(st.st_mode)) {
        /* Symlinks can't be bind-mounted, so copy the contents.
           The kernel implies AT_EMPTY_PATH for readlinkat
           since https://github.com/torvalds/linux/commit/65cfc6722361 (v2.6.39).
           See also: https://github.com/cyphar/libpathrs/issues/18 */
        auto symlinkTarget = readLinkAt(sourceFd.get(), CanonPath::root);
        auto [maybeParentFdOwned, parentFd, isRoot] = createDirsAndOpen(target.parent_path());
        auto filename = requireFilename();
        if (::symlinkat(symlinkTarget.data(), parentFd, filename.c_str()) == -1)
            throw SysError("creating symlink %s", PathFmt(chrootRootDirPath / target));
        /* Copy the write/access time from the source symlink. */
        const std::array<::timespec, 2> times = {st.st_atim, st.st_mtim};
        if (::utimensat(parentFd, filename.c_str(), times.data(), AT_SYMLINK_NOFOLLOW) == -1)
            throw SysError("changing write time of %s", PathFmt(chrootRootDirPath / target));
    } else {
        auto [maybeParentFdOwned, parentFd, isRoot] = createDirsAndOpen(target.parent_path());
        auto filename = requireFilename();
        /* Strictly speaking, O_NOFOLLOW is redundant because O_CREAT | O_EXCL would never follow links anyway. */
        AutoCloseFD destFd =
            ::openat(parentFd, filename.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0666);
        if (!destFd)
            throw SysError("creating regular file %s", PathFmt(chrootRootDirPath / target));
        bindMount(sourceFd.get(), destFd.get());
    }
}

static const std::filesystem::path procPath = "/proc";

static void restrictProcess(bool allowNewPrivileges, bool filterSyscalls, const std::string & platform)
{
    using namespace linux;

    /* Set the NO_NEW_PRIVS before doing seccomp/landlock setup.
       landlock_restrict_self requires either NO_NEW_PRIVS or CAP_SYS_ADMIN.
       With user namespaces we do get CAP_SYS_ADMIN. */
    if (!allowNewPrivileges)
        if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1)
            throw SysError("failed to set PR_SET_NO_NEW_PRIVS");

    setupSeccomp(filterSyscalls, allowNewPrivileges);

#if DO_LANDLOCK
    try {
        setupLandlock();
    } catch (SysError & e) {
        if (e.errNo != EPERM)
            throw;
        /* If allowNewPrivileges is true and we don't have CAP_SYS_ADMIN
           this code path might be hit. */
        warn("setting up landlock: %s", e.message());
    }
#endif

    setPersonality({
        .system = platform,
        /* For improved determinism. This assumes that we don't care about security benefits it provides,
           which might not be exactly true in case of FODs that download content the internet. */
        .disableASLR = true,
    });
}

void LinuxDerivationBuilder::enterChroot()
{
    auto & localSettings = store->getLocalSettings();
    restrictProcess(localSettings.allowNewPrivileges, localSettings.filterSyscalls, drv.platform);
}

namespace {

/**
 * The descriptors the sandbox helper starts with, besides the
 * pseudoterminal on its standard error.
 */
enum HelperFd : Descriptor {
    specFd = 3,
    userNamespaceFd = 4,
    sendPidFd = 5,
    cgroupDirFd = 6,
    /**
     * The overlay of the first veneer, followed by those of the others.
     */
    veneerFd = 7,
};

struct SandboxVeneer
{
    std::filesystem::path target;
    bool writable;
};

/**
 * The build user's ids outside the sandbox, which a writable veneer shows its
 * files as owned by.
 */
struct SandboxIds
{
    uid_t uid;
    gid_t gid;
    uid_t count;
};

struct SandboxBuiltin
{
    nlohmann::json drv;
    std::map<std::string, std::string> outputs;
    Strings hashedMirrors;
    /**
     * The daemon's settings, which the builtins read as globals.
     */
    std::map<std::string, std::string> settings;
#if NIX_WITH_AWS_AUTH
    std::optional<AwsCredentials> awsCredentials;
#endif
};

struct SandboxSpec
{
    Verbosity verbosity;
    bool requireDropSupplementaryGroups;
    bool userNamespace;
    bool privateNetwork;
    bool cgroup;
    std::filesystem::path chrootRootDir;
    std::string storeDir;
    PathsInChroot pathsInChroot;
    bool kvm;
    std::optional<std::filesystem::path> caFile;
    bool mountSys;
    std::string shmSize;
    bool lockEtc;
    /**
     * Where each veneer is mounted, its overlay at `veneerFd` plus its index.
     */
    std::vector<SandboxVeneer> veneers;
    SandboxIds hostIds;
    bool allowNewPrivileges;
    bool filterSyscalls;
    std::string platform;
    std::filesystem::path tmpDirInSandbox;
    uid_t uid;
    gid_t gid;
    std::string builder;
    Strings args;
    Strings env;
    std::optional<SandboxBuiltin> builtin;
};

nlohmann::json toJson(const SandboxSpec & spec)
{
    auto veneers = nlohmann::json::array();
    for (auto & veneer : spec.veneers)
        veneers.push_back({{"target", veneer.target.native()}, {"writable", veneer.writable}});

    auto pathsInChroot = nlohmann::json::array();
    for (auto & [target, path] : spec.pathsInChroot)
        pathsInChroot.push_back(
            {{"target", target.native()}, {"source", path.source.native()}, {"optional", path.optional}});

    nlohmann::json json{
        {"verbosity", spec.verbosity},
        {"requireDropSupplementaryGroups", spec.requireDropSupplementaryGroups},
        {"userNamespace", spec.userNamespace},
        {"privateNetwork", spec.privateNetwork},
        {"cgroup", spec.cgroup},
        {"chrootRootDir", spec.chrootRootDir.native()},
        {"storeDir", spec.storeDir},
        {"pathsInChroot", std::move(pathsInChroot)},
        {"kvm", spec.kvm},
        {"caFile", spec.caFile ? nlohmann::json(spec.caFile->native()) : nlohmann::json()},
        {"mountSys", spec.mountSys},
        {"shmSize", spec.shmSize},
        {"lockEtc", spec.lockEtc},
        {"veneers", veneers},
        {"hostIds", {{"uid", spec.hostIds.uid}, {"gid", spec.hostIds.gid}, {"count", spec.hostIds.count}}},
        {"allowNewPrivileges", spec.allowNewPrivileges},
        {"filterSyscalls", spec.filterSyscalls},
        {"platform", spec.platform},
        {"tmpDirInSandbox", spec.tmpDirInSandbox.native()},
        {"uid", spec.uid},
        {"gid", spec.gid},
        {"builder", spec.builder},
        {"args", spec.args},
        {"env", spec.env},
    };

    if (auto & builtin = spec.builtin) {
        json["builtin"] = {
            {"drv", builtin->drv},
            {"outputs", builtin->outputs},
            {"hashedMirrors", builtin->hashedMirrors},
            {"settings", builtin->settings},
        };
#if NIX_WITH_AWS_AUTH
        if (auto & credentials = builtin->awsCredentials)
            json["builtin"]["awsCredentials"] = {
                {"accessKeyId", credentials->accessKeyId},
                {"secretAccessKey", credentials->secretAccessKey},
                {"sessionToken",
                 credentials->sessionToken ? nlohmann::json(*credentials->sessionToken) : nlohmann::json()},
            };
#endif
    }

    return json;
}

SandboxSpec sandboxSpecFromJson(const nlohmann::json & json)
{
    std::vector<SandboxVeneer> veneers;
    for (auto & veneer : json.at("veneers"))
        veneers.push_back({.target = veneer.at("target").get<std::string>(), .writable = veneer.at("writable")});

    PathsInChroot pathsInChroot;
    for (auto & path : json.at("pathsInChroot"))
        pathsInChroot.emplace(
            path.at("target").get<std::string>(),
            ChrootPath{.source = path.at("source").get<std::string>(), .optional = path.at("optional")});

    std::optional<SandboxBuiltin> builtin;
    if (auto found = json.find("builtin"); found != json.end()) {
        builtin = SandboxBuiltin{
            .drv = found->at("drv"),
            .outputs = found->at("outputs"),
            .hashedMirrors = found->at("hashedMirrors"),
            .settings = found->at("settings"),
        };
#if NIX_WITH_AWS_AUTH
        if (auto credentials = found->find("awsCredentials"); credentials != found->end()) {
            auto & token = credentials->at("sessionToken");
            builtin->awsCredentials = AwsCredentials(
                credentials->at("accessKeyId"),
                credentials->at("secretAccessKey"),
                token.is_null() ? std::nullopt : std::optional<std::string>(token));
        }
#endif
    }

    auto & caFile = json.at("caFile");
    return SandboxSpec{
        .verbosity = json.at("verbosity"),
        .requireDropSupplementaryGroups = json.at("requireDropSupplementaryGroups"),
        .userNamespace = json.at("userNamespace"),
        .privateNetwork = json.at("privateNetwork"),
        .cgroup = json.at("cgroup"),
        .chrootRootDir = json.at("chrootRootDir").get<std::string>(),
        .storeDir = json.at("storeDir"),
        .pathsInChroot = std::move(pathsInChroot),
        .kvm = json.at("kvm"),
        .caFile = caFile.is_null() ? std::nullopt : std::optional<std::filesystem::path>(caFile.get<std::string>()),
        .mountSys = json.at("mountSys"),
        .shmSize = json.at("shmSize"),
        .lockEtc = json.at("lockEtc"),
        .veneers = std::move(veneers),
        .hostIds{
            .uid = json.at("hostIds").at("uid"),
            .gid = json.at("hostIds").at("gid"),
            .count = json.at("hostIds").at("count"),
        },
        .allowNewPrivileges = json.at("allowNewPrivileges"),
        .filterSyscalls = json.at("filterSyscalls"),
        .platform = json.at("platform"),
        .tmpDirInSandbox = json.at("tmpDirInSandbox").get<std::string>(),
        .uid = json.at("uid"),
        .gid = json.at("gid"),
        .builder = json.at("builder"),
        .args = json.at("args"),
        .env = json.at("env"),
        .builtin = std::move(builtin),
    };
}

} // namespace

uid_t ChrootLinuxDerivationBuilder::sandboxUid()
{
    return usingUserNamespace ? (!buildUser || buildUser->getUIDCount() == 1 ? 1000 : 0) : buildUser->getUID();
}

gid_t ChrootLinuxDerivationBuilder::sandboxGid()
{
    return usingUserNamespace ? (!buildUser || buildUser->getUIDCount() == 1 ? 100 : 0)
                              : ChrootDerivationBuilder::sandboxGid();
}

std::unique_ptr<UserLock> ChrootLinuxDerivationBuilder::getBuildUser()
{
    return acquireUserLock(
        settings.nixStateDir, store->getLocalSettings(), drvOptions.useUidRange(drv) ? 65536 : 1, true);
}

void ChrootLinuxDerivationBuilder::prepareUser()
{
    using namespace linux;

    if ((buildUser && buildUser->getUIDCount() != 1) || store->getLocalSettings().useCgroups) {
        experimentalFeatureSettings.require(Xp::Cgroups);

        /* If we're running from the daemon, then this will return the
           root cgroup of the service. Otherwise, it will return the
           current cgroup. */
        auto cgroupFS = getCgroupFS();
        if (!cgroupFS)
            throw Error("cannot determine the cgroups file system");
        auto rootCgroupPath = *cgroupFS / getRootCgroup().rel();
        if (!pathExists(rootCgroupPath))
            throw Error("expected cgroup directory %s", PathFmt(rootCgroupPath));

        auto owner = buildUser ? std::to_string(buildUser->getUID()) : std::to_string(getpid());
        cgroup = rootCgroupPath / fmt("nix-build@%s-%s", drvPath.hashPart(), owner);

        debug("using cgroup %s", PathFmt(*cgroup));

        /* When using a build user, record the cgroup we used for that
           user so that if we got interrupted previously, we can kill
           any left-over cgroup first. */
        if (buildUser) {
            auto cgroupsDir = std::filesystem::path{settings.nixStateDir} / "cgroups";
            createDirs(cgroupsDir);

            auto cgroupFile = cgroupsDir / std::to_string(buildUser->getUID());

            if (pathExists(cgroupFile)) {
                auto prevCgroup = readFile(cgroupFile);
                destroyCgroup(prevCgroup);
            }

            writeFile(cgroupFile, cgroup->native());
        }
    }

    // Kill any processes left in the cgroup or build user.
    UnixDerivationBuilderImpl::prepareUser();
}

void ChrootLinuxDerivationBuilder::prepareSandbox()
{
    ChrootDerivationBuilder::prepareSandbox();

    if (cgroup) {
        if (mkdir(cgroup->c_str(), 0755) != 0)
            throw SysError("creating cgroup %s", PathFmt(*cgroup));
        chownToBuilder(*cgroup);
        chownToBuilder(*cgroup / "cgroup.procs");
        chownToBuilder(*cgroup / "cgroup.threads");
        // chownToBuilder(*cgroup / "cgroup.subtree_control");
    }

    for (auto & manifest : drvOptions.veneers) {
        veneers.push_back(mountVeneer(manifest, store->printStorePath(manifest), false));
        createDirs(chrootRootDir / veneers.back().target.relative_path());
    }
    for (auto & [dir, manifest] : drvOptions.writableVeneers) {
        veneers.push_back(mountVeneer(manifest, tmpDirInSandbox() / dir, true));
        createDirs(tmpDir / dir);
    }
}

/**
 * What `veneer-helper veneer build` printed: the metadata trees of a veneer's
 * layers, top first, or the manifests of the layers it needs references for.
 */
struct BuiltVeneer
{
    bool built;
    std::vector<std::filesystem::path> lines;
};

static BuiltVeneer
buildVeneer(const std::filesystem::path & helper, const OsStrings & args, const std::optional<std::string> & references)
{
    AutoCloseFD input = memfd_create("nix-veneer-references", MFD_CLOEXEC);
    AutoCloseFD errors = memfd_create("nix-veneer-errors", MFD_CLOEXEC);
    if (!input || !errors)
        throw SysError("creating the input of the veneer helper");
    if (references) {
        writeFull(input.get(), *references);
        if (lseek(input.get(), 0, SEEK_SET) == -1)
            throw SysError("rewinding the input of the veneer helper");
    }

    Pipe output;
    output.create();
    std::array fds{
        FdRedirection{input.get(), FdRedirection::stdInput},
        FdRedirection{output.writeSide.get(), FdRedirection::stdOut},
        FdRedirection{errors.get(), FdRedirection::stdError},
    };
    auto pid = spawnProgram({.program = helper, .lookupPath = false, .args = args}, fds);
    output.writeSide.close();
    auto printed = drainFD(output.readSide.get());
    auto status = pid.wait();

    bool lacking = !references && WIFEXITED(status) && WEXITSTATUS(status) == 2;
    if (lseek(errors.get(), 0, SEEK_SET) == -1)
        throw SysError("rewinding the errors of the veneer helper");
    auto said = chomp(drainFD(errors.get()));
    if (!lacking && !statusOk(status))
        throw Error("%s %s: %s", PathFmt(helper), statusToString(status), said);
    if (!said.empty())
        warn("%s", said);

    BuiltVeneer result{.built = !lacking};
    for (auto & line : tokenizeString<Strings>(printed, "\n"))
        result.lines.emplace_back(line);
    return result;
}

/**
 * Mounts a tmpfs of its own on the veneer cache, with an inode for each 1152
 * bytes of `size`, since NixOS's /run allows 819,200 inodes and llvm22's
 * source veneer alone takes 185k.
 */
static void mountVeneerCache(
    const std::filesystem::path & helper,
    const std::filesystem::path & cache,
    uint64_t size,
    const std::filesystem::path & realStoreDir)
{
    auto mounted = [&] {
        struct statfs fs;
        return statfs(cache.c_str(), &fs) == 0 && fs.f_type == TMPFS_MAGIC
               && nix::stat(cache).st_dev != nix::stat(cache.parent_path()).st_dev;
    };
    if (pathExists(cache) && mounted())
        return;

    createDirs(cache);
    auto lockPath = cache.native() + ".lock";
    AutoCloseFD lock = open(lockPath.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (!lock || flock(lock.get(), LOCK_EX) == -1)
        throw SysError("locking %s", PathFmt(lockPath));
    if (mounted())
        return;

    try {
        runProgram(helper, false, {"veneer", "evict", "--cache", cache.native(), "--size", "0", realStoreDir.native()});
    } catch (Error & e) {
        warn("evicting the veneers beneath the veneer cache: %s", e.msg());
    }

    auto options = fmt("mode=0700,size=%d,nr_inodes=%d", size, size / 1152 + 1024);
    if (mount("tmpfs", cache.c_str(), "tmpfs", MS_NOSUID | MS_NODEV, options.c_str()) == -1)
        throw SysError("mounting a tmpfs on the veneer cache %s", PathFmt(cache));
}

/**
 * Minimal 3-block (12 KiB) uncompressed EROFS image containing only an empty
 * root directory, used once to probe kernel file-backed EROFS and overlayfs
 * `FSCONFIG_SET_FD` support on the cache filesystem.
 */
static std::string makeErofsProbeImage()
{
    constexpr size_t blockSize = 4096;
    std::string img(3 * blockSize, '\0');
    auto put16 = [&](size_t off, uint16_t v) {
        img[off] = char(v & 0xff);
        img[off + 1] = char((v >> 8) & 0xff);
    };
    auto put32 = [&](size_t off, uint32_t v) {
        for (size_t i = 0; i < 4; ++i)
            img[off + i] = char((v >> (i * 8)) & 0xff);
    };
    auto put64 = [&](size_t off, uint64_t v) {
        for (size_t i = 0; i < 8; ++i)
            img[off + i] = char((v >> (i * 8)) & 0xff);
    };

    constexpr size_t sb = 1024;
    put32(sb + 0, 0xE0F5E1E2U);
    img[sb + 12] = 12;
    put16(sb + 14, 0);
    put64(sb + 16, 1);
    put64(sb + 24, 315532800);
    put32(sb + 36, 3);
    put32(sb + 40, 2);
    put32(sb + 44, 1);
    img[sb + 54] = 0x50;
    img[sb + 56] = char(0x80);
    put32(sb + 80, 0x4);

    constexpr size_t xoff = blockSize;
    constexpr std::string_view metacopy = "overlay.metacopy";
    img[xoff + 0] = char(metacopy.size());
    img[xoff + 1] = 4;
    std::copy(metacopy.begin(), metacopy.end(), img.begin() + xoff + 4);

    constexpr size_t roff = 2 * blockSize;
    put16(roff + 0, 2U << 1);
    put16(roff + 4, 0040755);
    put16(roff + 6, 2);
    put32(roff + 8, 27);
    put32(roff + 20, 1);
    put64(roff + 32, 0);
    put16(roff + 40, 24);
    img[roff + 42] = 2;
    put64(roff + 44, 0);
    put16(roff + 52, 25);
    img[roff + 54] = 2;
    img[roff + 56] = '.';
    img[roff + 57] = '.';
    img[roff + 58] = '.';
    return img;
}

static AutoCloseFD mountErofsDetached(const std::filesystem::path & image)
{
    AutoCloseFD fs = fsopen("erofs", FSOPEN_CLOEXEC);
    if (!fs)
        throw SysError("opening an erofs context for %s", PathFmt(image));
    if (fsconfig(fs.get(), FSCONFIG_SET_STRING, "source", image.c_str(), 0) == -1)
        throw SysError("configuring erofs source %s", PathFmt(image));
    if (fsconfig(fs.get(), FSCONFIG_CMD_CREATE, nullptr, nullptr, 0) == -1)
        throw SysError("creating erofs superblock for %s", PathFmt(image));
    AutoCloseFD mnt =
        fsmount(fs.get(), FSMOUNT_CLOEXEC, MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV);
    if (!mnt)
        throw SysError("mounting erofs image %s", PathFmt(image));
    return mnt;
}

/**
 * Probes once per `(helper, cache)` pair whether `helper` supports `--erofs`
 * and this kernel supports detached file-backed EROFS attached to overlayfs
 * via `FSCONFIG_SET_FD` on `cache`'s filesystem.
 */
static bool probeErofsVeneers(
    const std::filesystem::path & helper,
    const std::filesystem::path & cache,
    const std::filesystem::path & realStoreDir)
{
    static std::mutex mu;
    static std::map<std::pair<std::string, std::string>, bool> probed;
    auto key = std::pair{helper.native(), cache.native()};
    {
        std::lock_guard lock(mu);
        if (auto it = probed.find(key); it != probed.end())
            return it->second;
    }

    bool helperSupports = false;
    try {
        auto help = runProgram(helper, false, {"veneer", "build", "--help"});
        helperSupports = help.find("--erofs") != std::string::npos;
    } catch (Error &) {
        helperSupports = false;
    }
    if (!helperSupports) {
        std::lock_guard lock(mu);
        probed.emplace(std::move(key), false);
        return false;
    }

    createDirs(cache);
    auto probePath =
        cache / fmt(".erofs-probe.%d.%d", getpid(), std::hash<std::thread::id>{}(std::this_thread::get_id()));
    auto probeData = makeErofsProbeImage();
    AutoCloseFD probeFd = open(probePath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (!probeFd) {
        // Don't poison the cache if the cache filesystem is transiently out of space or inodes.
        return false;
    }
    Finally unlinkProbe([&] { ::unlink(probePath.c_str()); });
    try {
        writeFull(probeFd.get(), probeData);
    } catch (SysError &) {
        return false;
    }
    probeFd.close();

    bool supported = false;
    try {
        AutoCloseFD erofsMnt = mountErofsDetached(probePath);
        AutoCloseFD ovl = fsopen("overlay", FSOPEN_CLOEXEC);
        if (ovl
            && fsconfig(ovl.get(), FSCONFIG_SET_FD, "lowerdir+", nullptr, erofsMnt.get()) == 0
            && fsconfig(ovl.get(), FSCONFIG_SET_STRING, "datadir+", realStoreDir.c_str(), 0) == 0
            && fsconfig(ovl.get(), FSCONFIG_SET_STRING, "metacopy", "on", 0) == 0
            && fsconfig(ovl.get(), FSCONFIG_CMD_CREATE, nullptr, nullptr, 0) == 0)
            supported = true;
    } catch (Error &) {
        supported = false;
    }

    std::lock_guard lock(mu);
    probed.emplace(std::move(key), supported);
    return supported;
}

LinuxVeneer mountLinuxVeneer(
    BuildingStore & store,
    const StorePath & drvPath,
    const std::filesystem::path & topTmpDir,
    size_t index,
    const StorePath & manifest,
    const std::filesystem::path & target,
    bool writable)
{
    auto & localSettings = store.getLocalSettings();
    auto & helper = localSettings.veneerHelper.get();
    if (!helper)
        throw Error("'%s' mounts veneers, but 'veneer-helper' is not set", store.printStorePath(drvPath));
    if (getuid() != 0)
        throw Error("'%s' mounts veneers, which only Nix running as root can", store.printStorePath(drvPath));

    auto & cache = localSettings.veneerCacheDir.get();
    bool useErofs = probeErofsVeneers(*helper, cache, store.getRealStoreDir());
    if (!useErofs)
        mountVeneerCache(*helper, cache, localSettings.veneerCacheSize.get(), store.getRealStoreDir());

    OsStrings args{
        "veneer",
        "build",
        "--cache",
        cache.native(),
        "--store-dir",
        store.storeDir,
        "--size",
        std::to_string(localSettings.veneerCacheSize.get()),
        "--spill",
        (topTmpDir / "veneer-trees" / std::to_string(index)).native(),
    };
    if (useErofs)
        args.emplace_back("--erofs");
    args.emplace_back(store.toRealPath(manifest).native());

    /* Only a veneer the cache lacks needs the manifest's references, which
       for a source veneer are a store path for every file. */
    std::optional<std::string> references;
    auto build = [&] {
        auto tried = buildVeneer(*helper, args, references);
        if (tried.built)
            return tried.lines;
        /* A layer's files take bytes from what it or a base below it refers
           to, all of which the top manifest's closure holds. */
        StorePathSet referenced;
        for (auto & layer : tried.lines)
            for (auto & reference : store.queryReferences(StorePath(layer.filename().string())))
                referenced.insert(reference);
        references.emplace();
        for (auto & reference : referenced)
            *references += store.printStorePath(reference) + "\n";
        args.insert(std::prev(args.end()), "--references");
        return buildVeneer(*helper, args, references).lines;
    };

    /* Eviction may remove a veneer between the helper printing its path and
       the lock on it, after which the path names nothing. */
    LinuxVeneer veneer{.target = target, .writable = writable};
    try {
        std::vector<std::pair<std::filesystem::path, bool>> layers;
        auto lockAll = [&](const std::vector<std::filesystem::path> & built) {
            veneer.locks.clear();
            layers.clear();
            for (auto & layer : built) {
                AutoCloseFD lock = open(layer.c_str(), O_RDONLY | O_CLOEXEC);
                if (!lock) {
                    if (errno != ENOENT)
                        throw SysError("opening the veneer %s", PathFmt(layer));
                    return false;
                }
                if (flock(lock.get(), LOCK_SH) == -1)
                    throw SysError("locking the veneer %s", PathFmt(layer));
                auto lockedStat = nix::fstat(lock.get());
                struct stat st;
                if (stat(layer.c_str(), &st) == -1 || st.st_ino != lockedStat.st_ino)
                    return false;
                layers.emplace_back(layer, S_ISREG(lockedStat.st_mode));
                veneer.locks.push_back(std::move(lock));
            }
            return true;
        };
        for (int attempt = 0;; ++attempt) {
            if (attempt == 3)
                throw Error("the veneer was evicted while it was being mounted");
            if (lockAll(build()))
                break;
        }

        AutoCloseFD fs = fsopen("overlay", FSOPEN_CLOEXEC);
        if (!fs)
            throw SysError("opening an overlay");
        std::vector<AutoCloseFD> erofsMounts;
        for (auto & [layer, isFile] : layers) {
            if (isFile) {
                AutoCloseFD erofsMnt = mountErofsDetached(layer);
                if (fsconfig(fs.get(), FSCONFIG_SET_FD, "lowerdir+", nullptr, erofsMnt.get()) == -1)
                    throw SysError("attaching erofs layer %s to the overlay", PathFmt(layer));
                erofsMounts.push_back(std::move(erofsMnt));
            } else {
                if (fsconfig(fs.get(), FSCONFIG_SET_STRING, "lowerdir+", layer.c_str(), 0) == -1)
                    throw SysError("setting 'lowerdir+' of the overlay");
            }
        }
        std::vector<std::pair<const char *, std::string>> options{
            {"datadir+", store.getRealStoreDir().native()},
            {"metacopy", "on"},
        };
        if (writable) {
            auto changes = topTmpDir / "veneers" / std::to_string(index);
            createDirs(changes / "upper");
            createDirs(changes / "work");
            options.emplace_back("upperdir", (changes / "upper").native());
            options.emplace_back("workdir", (changes / "work").native());
        }
        for (auto & [key, value] : options)
            if (fsconfig(fs.get(), FSCONFIG_SET_STRING, key, value.c_str(), 0) == -1)
                throw SysError("setting '%s' of the overlay", key);
        if (fsconfig(fs.get(), FSCONFIG_CMD_CREATE, nullptr, nullptr, 0) == -1)
            throw SysError("creating the overlay");
        erofsMounts.clear();
        veneer.mount = fsmount(
            fs.get(), FSMOUNT_CLOEXEC, (writable ? 0 : MOUNT_ATTR_RDONLY) | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV);
        if (!veneer.mount)
            throw SysError("mounting the overlay");
    } catch (Error & e) {
        e.addTrace({}, "while mounting the veneer of '%s'", store.printStorePath(manifest));
        throw;
    }
    return veneer;
}

void idmapLinuxVeneer(Descriptor mountFd, uid_t uid, gid_t gid, uint32_t count)
{
    Pipe entered, done;
    entered.create();
    done.create();
    Pid child = startProcess([&] {
        done.writeSide.close();
        if (unshare(CLONE_NEWUSER) == -1)
            _exit(1);
        writeFull(entered.writeSide.get(), "1");
        entered.writeSide.close();
        char c;
        while (::read(done.readSide.get(), &c, 1) == -1 && errno == EINTR)
            ;
        _exit(0);
    });
    entered.writeSide.close();
    done.readSide.close();
    if (drainFD(entered.readSide.get()) != "1")
        throw Error("creating the user namespace of the writable veneer");

    auto proc = procPath / std::to_string(static_cast<pid_t>(child));
    writeFile(proc / "uid_map", fmt("0 %d %d", uid, count));
    writeFile(proc / "gid_map", fmt("0 %d %d", gid, count));
    AutoCloseFD userNamespace = open((proc / "ns" / "user").c_str(), O_RDONLY | O_CLOEXEC);
    if (!userNamespace)
        throw SysError("opening the user namespace of the writable veneer");
    done.writeSide.close();
    child.wait();

    struct
    {
        uint64_t attrSet, attrClear, propagation, userNamespace;
    } attributes{.attrSet = MOUNT_ATTR_IDMAP, .userNamespace = uint64_t(userNamespace.get())};

    if (::syscall(__NR_mount_setattr, mountFd, "", AT_EMPTY_PATH, &attributes, sizeof(attributes)) == -1)
        throw SysError("mapping the owner of the writable veneer");
}

void attachLinuxVeneer(Descriptor mountFd, const std::filesystem::path & mountPoint)
{
    createDirs(mountPoint);
    auto dest = openDirectory(mountPoint, FinalSymlink::DontFollow);
    if (!dest)
        throw SysError(dest.error(), "opening directory %s", PathFmt(mountPoint));
    if (::move_mount(mountFd, "", dest.value().get(), "", MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH) == -1)
        throw SysError("mounting the veneer onto %s", PathFmt(mountPoint));
}

void detachLinuxVeneer(LinuxVeneer & veneer) noexcept
{
    if (!veneer.attached.empty()) {
        ::umount2(veneer.attached.c_str(), MNT_DETACH);
        veneer.attached.clear();
    }
}

ChrootLinuxDerivationBuilder::Veneer ChrootLinuxDerivationBuilder::mountVeneer(
    const StorePath & manifest, const std::filesystem::path & target, bool writable)
{
    return mountLinuxVeneer(*store, drvPath, topTmpDir, veneers.size(), manifest, target, writable);
}

std::optional<std::pair<std::filesystem::path, Descriptor>>
ChrootLinuxDerivationBuilder::inVeneer(const std::filesystem::path & file)
{
    for (auto & veneer : veneers) {
        auto relative = file.lexically_relative(veneer.target);
        if (!relative.empty() && *relative.begin() != "..")
            return std::pair{relative, veneer.mount.get()};
    }
    return std::nullopt;
}

void ChrootLinuxDerivationBuilder::startChild(Descriptor builderOut)
{
    /* Set up private namespaces for the build:

        - The PID namespace causes the build to start as PID 1.
          Processes outside of the chroot are not visible to those
          on the inside, but processes inside the chroot are
          visible from the outside (though with different PIDs).

        - The private mount namespace ensures that all the bind
          mounts we do will only show up in this process and its
          children, and will disappear automatically when we're
          done.

        - The private network namespace ensures that the builder
          cannot talk to the outside world (or vice versa).  It
          only has a private loopback interface. (Fixed-output
          derivations are not run in a private network namespace
          to allow functions like fetchurl to work.)

        - The IPC namespace prevents the builder from communicating
          with outside processes using SysV IPC mechanisms (shared
          memory, message queues, semaphores).  It also ensures
          that all IPC objects are destroyed when the builder
          exits.

        - The UTS namespace ensures that builders see a hostname of
          localhost rather than the actual hostname.

       We use a helper process to do the clone() to work around
       clone() being broken in multi-threaded programs due to
       at-fork handlers not being run. Note that we use
       CLONE_PARENT to ensure that the real builder is parented to
       us. A fork of the daemon would copy its page tables and hold
       the output locks of other goals, so the helper is a separate
       program.
    */

    userNamespaceSync.create();

    usingUserNamespace = userNamespacesSupported();

    sendPid.create();

    AutoCloseFD cgroupFd;
    if (cgroup) {
        cgroupFd = open(cgroup->c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (!cgroupFd)
            throw SysError("opening cgroup %s", PathFmt(*cgroup));
    }

    auto & localSettings = store->getLocalSettings();

    SandboxSpec spec{
        .verbosity = verbosity,
        .requireDropSupplementaryGroups = localSettings.requireDropSupplementaryGroups,
        .userNamespace = usingUserNamespace,
        .privateNetwork = derivationType.isSandboxed(),
        .cgroup = bool(cgroup),
        .chrootRootDir = chrootRootDir,
        .storeDir = store->storeDir,
        .pathsInChroot = pathsInChroot,
        .kvm = systemFeatures.count("kvm") > 0,
        .caFile = fileTransferSettings.caFile.get(),
        .mountSys = buildUser && buildUser->getUIDCount() != 1,
        .shmSize = localSettings.sandboxShmSize,
        .lockEtc = !drvOptions.useUidRange(drv),
        .veneers = veneers
                   | std::views::transform([](auto & veneer) { return SandboxVeneer{veneer.target, veneer.writable}; })
                   | std::ranges::to<std::vector>(),
        .hostIds{
            .uid = buildUser ? buildUser->getUID() : getuid(),
            .gid = buildUser ? buildUser->getGID() : getgid(),
            .count = buildUser ? buildUser->getUIDCount() : 1,
        },
        .allowNewPrivileges = localSettings.allowNewPrivileges,
        .filterSyscalls = localSettings.filterSyscalls,
        .platform = drv.platform,
        .tmpDirInSandbox = tmpDirInSandbox(),
        .uid = sandboxUid(),
        .gid = sandboxGid(),
        .builder = drv.builder,
    };

    if (drv.isBuiltin()) {
        /* All of them, since the helper does not read nix.conf and the
           daemon does not count its values as overridden. */
        std::map<std::string, AbstractConfig::SettingInfo> current;
        globalConfig.getSettings(current);

        auto & builtin = spec.builtin.emplace(
            SandboxBuiltin{
                .drv = drv,
                .hashedMirrors = localSettings.hashedMirrors,
#if NIX_WITH_AWS_AUTH
                .awsCredentials = preResolveAwsCredentials(),
#endif
            });
        for (auto & [name, setting] : current)
            builtin.settings.emplace(name, setting.value);
        for (auto & [name, _] : drv.outputs)
            builtin.outputs.emplace(name, store->printStorePath(scratchOutputs.at(name)));
    } else {
        StringRewriter rewrites(inputRewrites);
        spec.args.push_back(std::string(baseNameOf(drv.builder)));
        for (auto & arg : drv.args)
            spec.args.push_back(rewrites(arg));
        for (auto & [name, value] : env)
            spec.env.push_back(rewrites(name + "=" + value));
    }

    AutoCloseFD specFile = memfd_create("nix-sandbox-spec", MFD_CLOEXEC);
    if (!specFile)
        throw SysError("creating the sandbox spec");
    writeFull(specFile.get(), toJson(spec).dump());
    if (lseek(specFile.get(), 0, SEEK_SET) == -1)
        throw SysError("rewinding the sandbox spec");

    /* We need to open the slave early, before
       CLONE_NEWUSER. Otherwise we get EPERM when running as
       root. */
    auto slave = openRawSlave();
    std::vector<FdRedirection> fds{
        {slave.get(), STDERR_FILENO},
        {specFile.get(), specFd},
        {userNamespaceSync.readSide.get(), userNamespaceFd},
        {sendPid.writeSide.get(), sendPidFd},
    };
    if (cgroupFd)
        fds.push_back({cgroupFd.get(), cgroupDirFd});
    for (auto [index, veneer] : std::views::enumerate(veneers))
        fds.push_back({veneer.mount.get(), veneerFd + Descriptor(index)});

    helper = spawnProgram(
        {
            .program = getEnvNonEmpty("_NIX_SANDBOX_HELPER").value_or(NIX_SANDBOX_HELPER),
            .lookupPath = false,
            .restoreMounts = false,
        },
        fds);

    sendPid.writeSide.close();
}

void ChrootLinuxDerivationBuilder::awaitSetup(Descriptor builderOut)
{
    if (auto status = helper.wait(); !statusOk(status)) {
        processSandboxSetupMessages(builderOut);
        // Only reached if the child process didn't send an exception.
        throw Error("unable to start build process: %s", statusToString(status));
    }

    userNamespaceSync.readSide = -1;

    /* Make sure that we write *something* to the child in case of
       an exception. Note that merely closing
       `userNamespaceSync.writeSide` doesn't work in
       multi-threaded Nix, since several child processes may have
       inherited `writeSide` (and O_CLOEXEC doesn't help because
       the children may not do an execve). */
    bool userNamespaceSyncDone = false;
    Finally cleanup([&]() {
        try {
            if (!userNamespaceSyncDone)
                writeFull(userNamespaceSync.writeSide.get(), "0\n");
        } catch (...) {
        }
        userNamespaceSync.writeSide = -1;
    });

    FdSource sendPidSource(sendPid.readSide.get());
    auto ss = tokenizeString<std::vector<std::string>>(sendPidSource.readLine());
    assert(ss.size() == 1);
    pid = string2Int<pid_t>(ss[0]).value();
    auto thisProcPath = procPath / std::to_string(static_cast<pid_t>(pid));

    if (usingUserNamespace) {
        /* Set the UID/GID mapping of the builder's user namespace
           such that the sandbox user maps to the build user, or to
           the calling user (if build users are disabled). */
        uid_t hostUid = buildUser ? buildUser->getUID() : getuid();
        uid_t hostGid = buildUser ? buildUser->getGID() : getgid();
        uid_t nrIds = buildUser ? buildUser->getUIDCount() : 1;

        writeFile(thisProcPath / "uid_map", fmt("%d %d %d", sandboxUid(), hostUid, nrIds));

        if (!buildUser || buildUser->getUIDCount() == 1)
            writeFile(thisProcPath / "setgroups", "deny");

        writeFile(thisProcPath / "gid_map", fmt("%d %d %d", sandboxGid(), hostGid, nrIds));
    } else {
        debug("note: not using a user namespace");
        if (!buildUser)
            throw Error(
                "cannot perform a sandboxed build because user namespaces are not enabled; check /proc/sys/user/max_user_namespaces");
    }

    /* Now that we know the sandbox uid/gid, we can write
       /etc/passwd and /etc/group. */
    writeFile(
        chrootRootDir / "etc" / "passwd",
        fmt("root:x:0:0:Nix build user:%3%:/noshell\n"
            "nixbld:x:%1%:%2%:Nix build user:%3%:/noshell\n"
            "nobody:x:65534:65534:Nobody:/:/noshell\n",
            sandboxUid(),
            sandboxGid(),
            store->getLocalSettings().sandboxBuildDir.get().native()));

    writeFile(
        chrootRootDir / "etc" / "group",
        fmt("root:x:0:\n"
            "nixbld:!:%1%:\n"
            "nogroup:x:65534:\n",
            sandboxGid()));

    /* Save the mount- and user namespace of the child. We have to do this
     * *before* the child does a chroot. */
    auto sandboxPath = thisProcPath / "ns";
    sandboxMountNamespace = open((sandboxPath / "mnt").c_str(), O_RDONLY | O_CLOEXEC);
    if (sandboxMountNamespace.get() == -1)
        throw SysError("getting sandbox mount namespace");

    if (usingUserNamespace) {
        sandboxUserNamespace = open((sandboxPath / "user").c_str(), O_RDONLY | O_CLOEXEC);
        if (sandboxUserNamespace.get() == -1)
            throw SysError("getting sandbox user namespace");
    }

    /* Signal the builder that we've updated its user namespace. */
    writeFull(userNamespaceSync.writeSide.get(), "1\n");
    userNamespaceSyncDone = true;

    UnixDerivationBuilderImpl::awaitSetup(builderOut);
}

static void enterSandbox(SandboxSpec & spec)
{
    {
        AutoCloseFD userNamespaceSync = userNamespaceFd;
        if (readLine(userNamespaceSync.get()) != "1")
            throw Error("user namespace initialisation failed");
    }

    auto & chrootRootDir = spec.chrootRootDir;
    auto & pathsInChroot = spec.pathsInChroot;

    if (spec.privateNetwork) {

        /* Initialise the loopback interface. */
        AutoCloseFD fd(socket(PF_INET, SOCK_DGRAM, IPPROTO_IP));
        if (!fd)
            throw SysError("cannot open IP socket");

        using namespace std::string_view_literals;
        struct ifreq ifr = {};
        std::ranges::copy("lo"sv, ifr.ifr_name);
        ifr.ifr_flags = IFF_UP | IFF_LOOPBACK | IFF_RUNNING;
        if (ioctl(fd.get(), SIOCSIFFLAGS, &ifr) == -1)
            throw SysError("cannot set loopback interface flags");
    }

    /* Set the hostname etc. to fixed values. */
    char hostname[] = "localhost";
    if (sethostname(hostname, sizeof(hostname)) == -1)
        throw SysError("cannot set host name");
    char domainname[] = "(none)"; // kernel default
    if (setdomainname(domainname, sizeof(domainname)) == -1)
        throw SysError("cannot set domain name");

    /* Make all filesystems private.  This is necessary
       because subtrees may have been mounted as "shared"
       (MS_SHARED).  (Systemd does this, for instance.)  Even
       though we have a private mount namespace, mounting
       filesystems on top of a shared subtree still propagates
       outside of the namespace.  Making a subtree private is
       local to the namespace, though, so setting MS_PRIVATE
       does not affect the outside world. */
    if (mount(0, "/", 0, MS_PRIVATE | MS_REC, 0) == -1)
        throw SysError("unable to make '/' private");

    /* Bind-mount chroot directory to itself, to treat it as a
       different filesystem from /, as needed for pivot_root. */
    if (mount(chrootRootDir.c_str(), chrootRootDir.c_str(), 0, MS_BIND, 0) == -1)
        throw SysError("unable to bind mount %1%", PathFmt(chrootRootDir));

    /* Bind-mount the sandbox's Nix store onto itself so that
       we can mark it as a "shared" subtree, allowing bind
       mounts made in *this* mount namespace to be propagated
       into the child namespace created by the
       unshare(CLONE_NEWNS) call below.

       Marking chrootRootDir as MS_SHARED causes pivot_root()
       to fail with EINVAL. Don't know why. */
    std::filesystem::path chrootStoreDir = chrootRootDir / std::filesystem::path(spec.storeDir).relative_path();

    if (mount(chrootStoreDir.c_str(), chrootStoreDir.c_str(), 0, MS_BIND, 0) == -1)
        throw SysError("unable to bind mount the Nix store at %1%", PathFmt(chrootStoreDir));

    if (mount(0, chrootStoreDir.c_str(), 0, MS_SHARED, 0) == -1)
        throw SysError("unable to make %s shared", PathFmt(chrootStoreDir));

    /* Set up a nearly empty /dev, unless the user asked to
       bind-mount the host /dev. */
    Strings ss;
    if (pathsInChroot.find("/dev") == pathsInChroot.end()) {
        createDirs(chrootRootDir / "dev" / "shm");
        createDirs(chrootRootDir / "dev" / "pts");
        ss.push_back("/dev/full");
        if (spec.kvm) {
            if (pathExists("/dev/kvm")) {
                ss.push_back("/dev/kvm");
            } else {
                warn(
                    "KVM is enabled in system-features but /dev/kvm is not available. "
                    "QEMU builds may fall back to slow emulation. "
                    "Consider removing 'kvm' from system-features in nix.conf if KVM is not supported on this system.");
            }
        }
        ss.push_back("/dev/null");
        ss.push_back("/dev/random");
        ss.push_back("/dev/tty");
        ss.push_back("/dev/urandom");
        ss.push_back("/dev/zero");
        createSymlink("/proc/self/fd", chrootRootDir / "dev" / "fd");
        createSymlink("/proc/self/fd/0", chrootRootDir / "dev" / "stdin");
        createSymlink("/proc/self/fd/1", chrootRootDir / "dev" / "stdout");
        createSymlink("/proc/self/fd/2", chrootRootDir / "dev" / "stderr");
    }

    /* Fixed-output derivations typically need to access the
       network, so give them access to /etc/resolv.conf and so
       on. */
    if (!spec.privateNetwork) {
        // Only use nss functions to resolve hosts and
        // services. Don’t use it for anything else that may
        // be configured for this system. This limits the
        // potential impurities introduced in fixed-outputs.
        writeFile(chrootRootDir / "etc" / "nsswitch.conf", "hosts: files dns\nservices: files\n");

        /* N.B. it is realistic that these paths might not exist. It
           happens when testing Nix building fixed-output derivations
           within a pure derivation. */
        for (auto & path : {"/etc/resolv.conf", "/etc/services", "/etc/hosts"})
            if (pathExists(path))
                ss.push_back(path);

        if (auto & caFile = spec.caFile) {
            if (pathExists(*caFile))
                pathsInChroot.try_emplace(
                    "/etc/ssl/certs/ca-certificates.crt", canonPath(caFile->native(), true), true);
        }
    }

    for (auto & i : ss) {
        // For backwards-compatibility, resolve all the symlinks in the
        // chroot paths.
        auto canonicalPath = canonPath(i, true);
        pathsInChroot.emplace(i, canonicalPath);
    }

    /* We really do have to reopen the dirfd in the child, otherwise move_mount dies with EINVAL. */
    auto chrootRootDirFd = valueOr(
        openDirectory(chrootRootDir, FinalSymlink::DontFollow),
        NIX_THROW_NATIVE_SYS_ERROR_HANDLER("opening directory %s", PathFmt(chrootRootDir)));

    /* Bind-mount all the directories from the "host"
       filesystem that we want in the chroot
       environment. */
    for (const auto & [target, chrootPath] : pathsInChroot) {
        if (chrootPath.source == "/proc")
            continue; // backwards compatibility
#if HAVE_EMBEDDED_SANDBOX_SHELL
        if (chrootPath.source == "__embedded_sandbox_shell__") {
            static constexpr unsigned char sh[] = {
#  embed EMBEDDED_SANDBOX_SHELL_PATH
            };
            auto dst = chrootRootDir / target.relative_path();
            createDirs(dst.parent_path());
            writeFile(dst, std::string_view((const char *) sh, sizeof(sh)));
            chmod(dst, 0555);
        } else
#endif
        {
            const bool isTargetInStore = isInDir(target, spec.storeDir);
            doBind(
                chrootPath.source,
                chrootRootDirFd.get(),
                target.relative_path(),
                chrootRootDir,
                chrootPath.optional,
                /* Anything located at the logical store location should be readonly.
                   nosuid is just to further prevent oopsies. */
                /*readOnly=*/isTargetInStore,
                /*noSuid=*/isTargetInStore);
        }
    }

    for (auto [index, veneer] : std::views::enumerate(spec.veneers)) {
        AutoCloseFD mount = veneerFd + Descriptor(index);
        AutoCloseFD mountPoint = ::openat(
            chrootRootDirFd.get(),
            veneer.target.relative_path().c_str(),
            O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (!mountPoint)
            throw SysError("opening the mount point of the veneer %s", PathFmt(veneer.target));
        if (::move_mount(mount.get(), "", mountPoint.get(), "", MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH)
            == -1)
            throw SysError("mounting the veneer %s", PathFmt(veneer.target));
    }

    /* Bind a new instance of procfs on /proc. */
    createDirs(chrootRootDir / "proc");
    if (mount("none", (chrootRootDir / "proc").c_str(), "proc", 0, 0) == -1)
        throw SysError("mounting /proc");

    /* Mount sysfs on /sys. */
    if (spec.mountSys) {
        createDirs(chrootRootDir / "sys");
        if (mount("none", (chrootRootDir / "sys").c_str(), "sysfs", 0, 0) == -1)
            throw SysError("mounting /sys");
    }

    /* Mount a new tmpfs on /dev/shm to ensure that whatever
       the builder puts in /dev/shm is cleaned up automatically. */
    if (pathExists("/dev/shm")
        && mount("none", (chrootRootDir / "dev" / "shm").c_str(), "tmpfs", 0, fmt("size=%s", spec.shmSize).c_str())
               == -1)
        throw SysError("mounting /dev/shm");

    /* Mount a new devpts on /dev/pts.  Note that this
       requires the kernel to be compiled with
       CONFIG_DEVPTS_MULTIPLE_INSTANCES=y (which is the case
       if /dev/ptx/ptmx exists). */
    if (pathExists("/dev/pts/ptmx") && !pathExists(chrootRootDir / "dev" / "ptmx")
        && !pathsInChroot.count("/dev/pts")) {
        if (mount("none", (chrootRootDir / "dev" / "pts").c_str(), "devpts", 0, "newinstance,mode=0620") == 0) {
            createSymlink("/dev/pts/ptmx", chrootRootDir / "dev" / "ptmx");

            /* Make sure /dev/pts/ptmx is world-writable.  With some
                Linux versions, it is created with permissions 0.  */
            chmod(chrootRootDir / "dev" / "pts" / "ptmx", 0666);
        } else {
            if (errno != EINVAL)
                throw SysError("mounting /dev/pts");
            doBind("/dev/pts", chrootRootDirFd.get(), "dev/pts", chrootRootDir);
            doBind("/dev/ptmx", chrootRootDirFd.get(), "dev/ptmx", chrootRootDir);
        }
    }

    /* Make /etc unwritable */
    if (spec.lockEtc)
        chmod(chrootRootDir / "etc", 0555);

    /* Unshare this mount namespace. This is necessary because
       pivot_root() below changes the root of the mount
       namespace. This means that the call to setns() in
       addDependency() would hide the host's filesystem,
       making it impossible to bind-mount paths from the host
       Nix store into the sandbox. Therefore, we save the
       pre-pivot_root namespace in
       sandboxMountNamespace. Since we made /nix/store a
       shared subtree above, this allows addDependency() to
       make paths appear in the sandbox. */
    if (unshare(CLONE_NEWNS) == -1)
        throw SysError("unsharing mount namespace");

    /* Unshare the cgroup namespace. This means
       /proc/self/cgroup will show the child's cgroup as '/'
       rather than whatever it is in the parent. */
    if (spec.cgroup && unshare(CLONE_NEWCGROUP) == -1)
        throw SysError("unsharing cgroup namespace");

    /* Do the chroot(). */
    if (chdir(chrootRootDir.c_str()) == -1)
        throw SysError("cannot change directory to %1%", PathFmt(chrootRootDir));

    if (mkdir("real-root", 0500) == -1)
        throw SysError("cannot create real-root directory");

    if (pivot_root(".", "real-root") == -1)
        throw SysError("cannot pivot old root directory onto %1%", PathFmt(chrootRootDir / "real-root"));

    if (chroot(".") == -1)
        throw SysError("cannot change root directory to %1%", PathFmt(chrootRootDir));

    if (umount2("real-root", MNT_DETACH) == -1)
        throw SysError("cannot unmount real root filesystem");

    if (rmdir("real-root") == -1)
        throw SysError("cannot remove real-root directory");

    restrictProcess(spec.allowNewPrivileges, spec.filterSyscalls, spec.platform);
}

[[noreturn]] static void runSandboxed(SandboxSpec & spec)
{
    bool sendException = true;

    try {
        commonChildInit();

        std::optional<BasicDerivation> drv;
        std::optional<BuiltinBuilderContext> ctx;
        if (auto & builtin = spec.builtin) {
            /* The daemon already accepted the derivation, and its client's
               experimental features never reach this process. */
            ExperimentalFeatureSettings allFeatures;
            allFeatures.experimentalFeatures = allExperimentalFeatures();
            drv = nlohmann::adl_serializer<BasicDerivation>::from_json(builtin->drv, allFeatures);
            ctx.emplace(
                BuiltinBuilderContext{
                    .drv = *drv,
                    .outputs = builtin->outputs,
                    .hashedMirrors = builtin->hashedMirrors,
                    .tmpDirInSandbox = spec.tmpDirInSandbox,
#if NIX_WITH_AWS_AUTH
                    .awsCredentials = builtin->awsCredentials,
#endif
                });
            readFetchurlSecrets(*ctx);
        }

        enterSandbox(spec);

        if (chdir(spec.tmpDirInSandbox.c_str()) == -1)
            throw SysError("changing into %1%", PathFmt(spec.tmpDirInSandbox));

        unix::closeExtraFDs();

        struct rlimit limit = {0, RLIM_INFINITY};
        setrlimit(RLIMIT_CORE, &limit);

        umask(0022);

        preserveDeathSignal([&]() {
            /* Switch to the sandbox uid/gid in the user namespace,
               which corresponds to the build user or calling user in
               the parent namespace. */
            if (setgid(spec.gid) == -1)
                throw SysError("setgid failed");
            if (setuid(spec.uid) == -1)
                throw SysError("setuid failed");
        });

        writeFull(STDERR_FILENO, std::string("\2\n"));

        sendException = false;

        if (ctx)
            runBuiltinBuilder(*ctx);

        execve(requireCString(spec.builder), stringsToCharPtrs(spec.args).data(), stringsToCharPtrs(spec.env).data());

        throw SysError("executing '%1%'", spec.builder);

    } catch (...) {
        handleChildException(sendException);
        _exit(1);
    }
}

/**
 * Shows the files of each writable veneer as owned by the build user, since
 * the metadata trees are root's. Only the initial user namespace may change
 * the overlay made there, so this runs before the clone.
 */
static void idmapWritableVeneers(const SandboxSpec & spec)
{
    if (std::ranges::none_of(spec.veneers, &SandboxVeneer::writable))
        return;

    Pipe entered, done;
    entered.create();
    done.create();
    Pid child = startProcess([&] {
        done.writeSide.close();
        if (unshare(CLONE_NEWUSER) == -1)
            _exit(1);
        writeFull(entered.writeSide.get(), "1");
        entered.writeSide.close();
        char c;
        while (::read(done.readSide.get(), &c, 1) == -1 && errno == EINTR)
            ;
        _exit(0);
    });
    entered.writeSide.close();
    done.readSide.close();
    if (drainFD(entered.readSide.get()) != "1")
        throw Error("creating the user namespace of the writable veneers");

    auto proc = procPath / std::to_string(static_cast<pid_t>(child));
    writeFile(proc / "uid_map", fmt("0 %d %d", spec.hostIds.uid, spec.hostIds.count));
    writeFile(proc / "gid_map", fmt("0 %d %d", spec.hostIds.gid, spec.hostIds.count));
    AutoCloseFD userNamespace = open((proc / "ns" / "user").c_str(), O_RDONLY | O_CLOEXEC);
    if (!userNamespace)
        throw SysError("opening the user namespace of the writable veneers");
    done.writeSide.close();
    child.wait();

    struct
    {
        uint64_t attrSet, attrClear, propagation, userNamespace;
    } attributes{.attrSet = MOUNT_ATTR_IDMAP, .userNamespace = uint64_t(userNamespace.get())};

    for (auto [index, veneer] : std::views::enumerate(spec.veneers))
        if (veneer.writable
            && ::syscall(
                   __NR_mount_setattr, veneerFd + Descriptor(index), "", AT_EMPTY_PATH, &attributes, sizeof(attributes))
                   == -1)
            throw SysError("mapping the owner of the veneer %s", PathFmt(veneer.target));
}

void sandboxHelperMain()
{
    logger = makeSimpleLogger().release();

    try {
        auto spec = [] {
            AutoCloseFD specFile = specFd;
            return sandboxSpecFromJson(nlohmann::json::parse(drainFD(specFile.get())));
        }();
        verbosity = spec.verbosity;

        if (auto & builtin = spec.builtin) {
            /* The builtins read their settings as globals and may need
               the NSS libraries, which a chroot hides. Settings gated by
               an experimental feature need it first. */
            initLibStore(false);
            if (auto features = get(builtin->settings, "experimental-features"))
                globalConfig.set("experimental-features", *features);
            for (auto & [name, value] : builtin->settings)
                globalConfig.set(name, value);
        }

        /* Drop additional groups here because we can't do it
           after we've created the new user namespace. */
        if (setgroups(0, 0) == -1) {
            if (errno != EPERM)
                throw SysError("setgroups failed");
            if (spec.requireDropSupplementaryGroups)
                throw Error(
                    "setgroups failed. Set the require-drop-supplementary-groups option to false to skip this step.");
        }

        idmapWritableVeneers(spec);

        ProcessOptions options;
        if (spec.cgroup)
            options.cgroupFd = cgroupDirFd;
        options.cloneFlags = CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_PARENT | SIGCHLD;
        if (spec.privateNetwork)
            options.cloneFlags |= CLONE_NEWNET;
        if (spec.userNamespace)
            options.cloneFlags |= CLONE_NEWUSER;

        pid_t child = startProcess([&]() { runSandboxed(spec); }, options);

        writeFull(sendPidFd, fmt("%d\n", child));
        _exit(0);
    } catch (...) {
        handleChildException(true);
        _exit(1);
    }
}

BuilderExit ChrootLinuxDerivationBuilder::unprepareBuild()
{
    /* Closing the last reference to the sandbox's mount namespace unmounts every bind mount in it
       before close() returns, a cost per input path that would otherwise stall every other goal.
       The veneers outlive the recursive daemon, which opens build files through them. */
    auto builderExit = UnixDerivationBuilderImpl::unprepareBuild();
    if (sandboxMountNamespace || sandboxUserNamespace || !veneers.empty())
        std::thread([mountNamespace = std::move(sandboxMountNamespace),
                     userNamespace = std::move(sandboxUserNamespace),
                     veneers = std::move(veneers)]() mutable {
            try {
                mountNamespace.close();
                userNamespace.close();
                veneers.clear();
            } catch (...) {
                ignoreExceptionInDestructor();
            }
        }).detach();

    return builderExit;
}

void ChrootLinuxDerivationBuilder::killSandbox(bool getStats)
{
    using namespace linux;

    if (cgroup) {
        auto stats = destroyCgroup(*cgroup);
        if (getStats) {
            timings.cpuUser = stats.cpuUser;
            timings.cpuSystem = stats.cpuSystem;
            timings.memoryPeak = stats.memoryPeak;
        }
        return;
    }

    UnixDerivationBuilderImpl::killSandbox(getStats);
}

void ChrootLinuxDerivationBuilder::addDependencyImpl(const StorePath & path)
{
    auto [source, targetRelPath] = ChrootDerivationBuilder::addDependencyPrep(path);
    assert(targetRelPath.is_relative()); /* The path is relative to the chroot. */

    /* Bind-mount the path into the sandbox. This requires
       entering its mount namespace, which is not possible
       in multithreaded programs. So we do this in a
       child process.*/
    Pid child(startProcess([&]() {
        if (usingUserNamespace && (setns(sandboxUserNamespace.get(), CLONE_NEWUSER) == -1))
            throw SysError("entering sandbox user namespace");

        if (setns(sandboxMountNamespace.get(), CLONE_NEWNS) == -1)
            throw SysError("entering sandbox mount namespace");

        /* We really do have to reopen the dirfd in the child, otherwise move_mount dies with EINVAL. */
        auto chrootRootDirFd = valueOr(
            openDirectory(chrootRootDir, FinalSymlink::DontFollow),
            NIX_THROW_NATIVE_SYS_ERROR_HANDLER("opening directory %s", PathFmt(chrootRootDir)));

        doBind(
            source,
            chrootRootDirFd.get(),
            targetRelPath,
            chrootRootDir,
            /*optional=*/false,
            /*readOnly=*/true,
            /*noSuid=*/true);

        _exit(0);
    }));

    int status = child.wait();
    if (!statusOk(status))
        throw Error("could not add path '%s' to sandbox: %s", store->printStorePath(path), statusToString(status));
}

} // namespace nix
