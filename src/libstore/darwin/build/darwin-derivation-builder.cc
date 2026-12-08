#include "unix-derivation-builder-impl.hh"
#include "darwin-derivation-builder.hh"
#include "sandbox-helper.hh"
#include "unix/build/child-impl.hh"

#include "store-config-private.hh"

#include "nix/store/builtins.hh"
#include "nix/store/globals.hh"
#include "nix/util/config-global.hh"
#include "nix/util/current-process.hh"
#include "nix/util/environment-variables.hh"
#include "nix/util/file-descriptor.hh"
#include "nix/util/finally.hh"
#include "nix/util/logging.hh"
#include "nix/util/processes.hh"
#include "nix/util/util.hh"

#include <nlohmann/json.hpp>

#include <crt_externs.h>
#include <map>
#include <signal.h>
#include <spawn.h>
#include <sys/resource.h>
#include <unistd.h>
#include <sys/sysctl.h>
#include <sandbox.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/msg.h>
#include <sys/sem.h>

/* This definition is undocumented but depended upon by all major browsers. */
extern "C" int
sandbox_init_with_parameters(const char * profile, uint64_t flags, const char * const parameters[], char ** errorbuf);

/* Darwin IPC structures and constants */
#define IPCS_MAGIC 0x00000001
#define IPCS_SHM_ITER 0x00000002
#define IPCS_SEM_ITER 0x00000020
#define IPCS_MSG_ITER 0x00000200
#define IPCS_SHM_SYSCTL "kern.sysv.ipcs.shm"
#define IPCS_MSG_SYSCTL "kern.sysv.ipcs.msg"
#define IPCS_SEM_SYSCTL "kern.sysv.ipcs.sem"

struct IpcsCommand
{
    uint32_t ipcs_magic;
    uint32_t ipcs_op;
    uint32_t ipcs_cursor;
    uint32_t ipcs_datalen;
    void * ipcs_data;
};

namespace nix {

/* Quote a string as an SBPL string literal. Escapes two characters: `\` which escapes
   the next character and `"` which ends the literal when they are not escaped.
   This keeps derivation-defined `__impureHostDeps` and other settings from injecting profile rules. */
static std::string sbplQuote(std::string_view s)
{
    std::string res = "\"";
    for (auto c : s) {
        if (c == '"' || c == '\\')
            res += '\\';
        res += c;
    }
    res += '"';
    return res;
}

void DarwinDerivationBuilder::prepareSandbox()
{
    pathsInChroot = getPathsInSandbox();
}

std::string DarwinDerivationBuilder::makeSandboxProfile()
{
    /* This has to appear before import statements. */
    std::string sandboxProfile = "(version 1)\n";

    if (useSandbox) {

        /* Lots and lots and lots of file functions freak out if they can't stat their full ancestry */
        StringSet ancestry;

        /* We build the ancestry before adding all inputPaths to the store because we know they'll
           all have the same parents (the store), and there might be lots of inputs. This isn't
           particularly efficient... I doubt it'll be a bottleneck in practice */
        for (auto & i : pathsInChroot) {
            std::filesystem::path cur = i.first;
            while (cur != "/") {
                cur = cur.parent_path();
                ancestry.insert(cur.native());
            }
        }

        /* And we want the store in there regardless of how empty pathsInChroot. We include the innermost
           path component this time, since it's typically /nix/store and we care about that. */
        std::filesystem::path cur = store->storeDir;
        while (cur != "/") {
            ancestry.insert(cur.native());
            cur = cur.parent_path();
        }

        /* Add all our input paths to the chroot */
        for (auto & i : inputPaths) {
            if (hiddenInputPaths.contains(i))
                continue;
            auto p = store->printStorePath(i);
            pathsInChroot.insert_or_assign(p, ChrootPath{.source = p});
        }

        /* Violations will go to the syslog if you set this. Unfortunately the destination does not appear to be
         * configurable */
        if (store->getLocalSettings().darwinLogSandboxViolations) {
            sandboxProfile += "(deny default)\n";
        } else {
            sandboxProfile += "(deny default (with no-log))\n";
        }

        sandboxProfile +=
#include "sandbox-defaults.sb"
            ;

        if (!derivationType.isSandboxed())
            sandboxProfile +=
#include "sandbox-network.sb"
                ;

        /* Add the output paths we'll use at build-time to the chroot */
        sandboxProfile += "(allow file-read* file-write* process-exec\n";
        for (auto & [_, path] : scratchOutputs)
            sandboxProfile += fmt("\t(subpath %s)\n", sbplQuote(store->printStorePath(path)));

        sandboxProfile += ")\n";

        /* Our inputs (transitive dependencies and any impurities computed above)
           without file-write* allowed, access() incorrectly returns EPERM.

           The sandbox compiler merges all path filters of an operation into a single
           pattern table that must stay below 64 KiB, regardless of how many (allow ...)
           forms they are spread over (see https://github.com/NixOS/nix/issues/4119).
           A group guarded by a distinct (prefix ...) filter gets its own table, so we
           bucket store paths by the first character of their hash. The guard is a
           superset of every filter in its group, so it does not change what is allowed. */

        std::map<char, std::string> bucketedStorePathProfiles;
        std::string otherSandboxPathsProfile;

        for (auto & i : pathsInChroot) {
            if (i.first != i.second.source)
                throw Error(
                    "can't map %1% to %2%: mismatched impure paths not supported on Darwin",
                    PathFmt(i.first),
                    PathFmt(i.second.source));

            std::string path = i.first;
            auto optSt = maybeLstat(path.c_str());
            if (!optSt) {
                if (i.second.optional)
                    continue;
                throw SysError("getting attributes of required path '%s", path);
            }

            /* Store paths are bucketed by the store path hash'es first
               character, creating 32 buckets. This allows us to fit around 10k
               store paths into the sandbox. Everything else (impure deps or
               manually specified sandbox-paths) is bundled into a separate
               clause.

               One step further would be to use two characters for the prefix, yielding
               1024 buckets. However, we're already seeing the "profile too large" error
               instead of the "data object length <> exceeds maximum (65535)" error at 12k
               paths, so we aren't bottlenecked by the number of buckets. */

            /* For future: One additional trick we can pull here is to reduce the path to a
               (prefix "$storePrefix/<hash>-"), which is shorter than either a subpath, or
               a literal value. It should be safe as hashes are unique. */
            std::string profileRule = S_ISDIR(optSt->st_mode) ? fmt("\t\t(subpath %s)\n", sbplQuote(path))
                                                              : fmt("\t\t(literal %s)\n", sbplQuote(path));

            /* Legitimate derivation input paths are already lexically canonical. */
            if (store->isInStore(path)) {
                /* Anything that's inside the store must also be a valid StorePath (or a path under it).
                   Any other path under the store directory is an implementation detail of Nix.
                   (currently that's only .links/ directory). */
                auto [sp, subdir] = store->toStorePath(path);
                /* Bucket by the nix32 first char, which is uniformly distributed in the long run. */
                bucketedStorePathProfiles[sp.hashPart().front()] += profileRule;
            } else {
                otherSandboxPathsProfile += profileRule;
            }
        }

        if (!otherSandboxPathsProfile.empty()) /* Avoid a repeat of CVE-2026-110451. */
            sandboxProfile += fmt("(allow file-read* file-write* process-exec\n%s)\n", otherSandboxPathsProfile);

        const auto storePrefix = store->storeDir + '/';
        for (const auto & [bucket, filters] : bucketedStorePathProfiles) {
            assert(!filters.empty()); /* Just to be safe. */
            const auto prefix = storePrefix + bucket;
            sandboxProfile +=
                fmt("(allow file-read* file-write* process-exec\n"
                    "\t(require-all (prefix %s)\n"
                    "\t\t(require-any\n%s)))\n",
                    sbplQuote(prefix),
                    filters);
        }

        /* Allow file-read* on full directory hierarchy to self. Allows realpath() */
        sandboxProfile += "(allow file-read*\n";
        assert(!ancestry.empty()); /* Just to be safe. */
        for (auto & i : ancestry) {
            sandboxProfile += fmt("\t(literal %s)\n", sbplQuote(i));
        }
        sandboxProfile += ")\n";

        sandboxProfile += drvOptions.additionalSandboxProfile;
    } else
        sandboxProfile +=
#include "sandbox-minimal.sb"
            ;

    debug("Generated sandbox profile:");
    debug(sandboxProfile);

    return sandboxProfile;
}

namespace {

/**
 * The descriptor the sandbox helper reads its spec from, besides the
 * pseudoterminal on its standard error.
 */
constexpr Descriptor specFd = 3;

struct BuildUserIds
{
    uid_t uid;
    gid_t gid;
    std::vector<gid_t> groups;
};

struct SandboxBuiltin
{
    nlohmann::json drv;
    std::map<std::string, std::string> outputs;
    Strings hashedMirrors;
    /**
     * The settings that differ from their defaults, which the builtins
     * read as globals.
     */
    std::map<std::string, std::string> settings;
#if NIX_WITH_AWS_AUTH
    std::optional<AwsCredentials> awsCredentials;
#endif
};

struct SandboxSpec
{
    Verbosity verbosity;
    std::filesystem::path tmpDirInSandbox;
    std::optional<BuildUserIds> user;
    std::optional<std::string> profile;
    Strings profileParams;
    std::optional<rlim_t> stackSize;
    std::string platform;
    std::string builder;
    Strings args;
    Strings env;
    std::optional<SandboxBuiltin> builtin;
};

nlohmann::json toJson(const SandboxSpec & spec)
{
    nlohmann::json json{
        {"verbosity", spec.verbosity},
        {"tmpDirInSandbox", spec.tmpDirInSandbox.native()},
        {"profile", spec.profile ? nlohmann::json(*spec.profile) : nlohmann::json()},
        {"profileParams", spec.profileParams},
        {"stackSize", spec.stackSize ? nlohmann::json(*spec.stackSize) : nlohmann::json()},
        {"platform", spec.platform},
        {"builder", spec.builder},
        {"args", spec.args},
        {"env", spec.env},
    };

    if (auto & user = spec.user)
        json["user"] = {{"uid", user->uid}, {"gid", user->gid}, {"groups", user->groups}};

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
    std::optional<BuildUserIds> user;
    if (auto found = json.find("user"); found != json.end())
        user = BuildUserIds{.uid = found->at("uid"), .gid = found->at("gid"), .groups = found->at("groups")};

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

    auto & profile = json.at("profile");
    auto & stackSize = json.at("stackSize");
    return SandboxSpec{
        .verbosity = json.at("verbosity"),
        .tmpDirInSandbox = json.at("tmpDirInSandbox").get<std::string>(),
        .user = std::move(user),
        .profile = profile.is_null() ? std::nullopt : std::optional<std::string>(profile),
        .profileParams = json.at("profileParams"),
        .stackSize = stackSize.is_null() ? std::nullopt : std::optional<rlim_t>(stackSize.get<rlim_t>()),
        .platform = json.at("platform"),
        .builder = json.at("builder"),
        .args = json.at("args"),
        .env = json.at("env"),
        .builtin = std::move(builtin),
    };
}

[[noreturn]] void execBuilder(const SandboxSpec & spec)
{
    posix_spawnattr_t attrp;

    if (posix_spawnattr_init(&attrp))
        throw SysError("failed to initialize builder");

    if (posix_spawnattr_setflags(&attrp, POSIX_SPAWN_SETEXEC))
        throw SysError("failed to initialize builder");

    if (spec.platform == "aarch64-darwin") {
        // Unset kern.curproc_arch_affinity so we can escape Rosetta
        int affinity = 0;
        sysctlbyname("kern.curproc_arch_affinity", NULL, NULL, &affinity, sizeof(affinity));

        cpu_type_t cpu = CPU_TYPE_ARM64;
        posix_spawnattr_setbinpref_np(&attrp, 1, &cpu, NULL);
    } else if (spec.platform == "x86_64-darwin") {
        cpu_type_t cpu = CPU_TYPE_X86_64;
        posix_spawnattr_setbinpref_np(&attrp, 1, &cpu, NULL);
    }

    int err = posix_spawn(
        NULL,
        spec.builder.c_str(),
        NULL,
        &attrp,
        stringsToCharPtrs(spec.args).data(),
        stringsToCharPtrs(spec.env).data());
    throw SysError(err, "executing '%1%'", spec.builder);
}

[[noreturn]] void runSandboxed(const SandboxSpec & spec)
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

        if (chdir(spec.tmpDirInSandbox.c_str()) == -1)
            throw SysError("changing into %1%", PathFmt(spec.tmpDirInSandbox));

        unix::closeExtraFDs();

        struct rlimit limit = {0, RLIM_INFINITY};
        setrlimit(RLIMIT_CORE, &limit);

        if (auto stackSize = spec.stackSize; stackSize && getrlimit(RLIMIT_STACK, &limit) == 0) {
            limit.rlim_cur = *stackSize;
            setrlimit(RLIMIT_STACK, &limit);
        }

        umask(0022);

        if (auto & user = spec.user) {
            if (setgroups(user->groups.size(), user->groups.data()) == -1)
                throw SysError("cannot set supplementary groups of build user");

            if (setgid(user->gid) == -1 || getgid() != user->gid || getegid() != user->gid)
                throw SysError("setgid failed");

            if (setuid(user->uid) == -1 || getuid() != user->uid || geteuid() != user->uid)
                throw SysError("setuid failed");
        }

        if (auto & profile = spec.profile) {
            char * sandboxError = nullptr;
            if (sandbox_init_with_parameters(
                    profile->c_str(), 0, stringsToCharPtrs(spec.profileParams).data(), &sandboxError))
                throw Error("failed to configure sandbox: %s", sandboxError ? sandboxError : "(null)");
        }

        writeFull(STDERR_FILENO, std::string("\2\n"));

        sendException = false;

        if (ctx)
            runBuiltinBuilder(*ctx);

        execBuilder(spec);

    } catch (...) {
        handleChildException(sendException);
        _exit(1);
    }
}

} // namespace

void DarwinDerivationBuilder::prepareChild()
{
    auto & localSettings = store->getLocalSettings();

    SandboxSpec spec{
        .verbosity = verbosity,
        .tmpDirInSandbox = tmpDirInSandbox(),
        .platform = drv.platform,
        .builder = drv.builder,
    };

    if (buildUser)
        spec.user = BuildUserIds{
            .uid = buildUser->getUID(),
            .gid = buildUser->getGID(),
            .groups = buildUser->getSupplementaryGIDs(),
        };

    if (getEnv("_NIX_TEST_NO_SANDBOX") != "1") {
        spec.profile = makeSandboxProfile();

        /* The tmpDir in scope points at the temporary build directory for our derivation. Some packages try
           different mechanisms to find temporary directories, so we want to open up a broader place for them to put
           their files, if needed. */
        std::string globalTmpDir = canonPath(defaultTempDir().native(), true).native();

        /* They don't like trailing slashes on subpath directives */
        while (!globalTmpDir.empty() && globalTmpDir.back() == '/')
            globalTmpDir.pop_back();

        spec.profileParams = {"_NIX_BUILD_TOP", tmpDir.native(), "_GLOBAL_TMP_DIR", globalTmpDir};
        if (drvOptions.allowLocalNetworking)
            spec.profileParams.insert(spec.profileParams.end(), {"_ALLOW_LOCAL_NETWORKING", "1"});
    }

    spec.stackSize = getInheritedProcessContext().stackSize;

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

    sandboxSpec = toJson(spec).dump();
    slave = openRawSlave();
}

void DarwinDerivationBuilder::startChild()
{
    Pipe specPipe;
    specPipe.create();

    posix_spawn_file_actions_t actions;
    if (int err = posix_spawn_file_actions_init(&actions))
        throw SysError(err, "initializing the sandbox helper's descriptors");
    Finally destroyActions([&] { posix_spawn_file_actions_destroy(&actions); });
    /* commonChildInit() reroutes stdin by opening /dev/null and closing
       the new descriptor, which closes stdin when 0 was the free slot. */
    if (int err = posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDWR, 0))
        throw SysError(err, "giving the sandbox helper a stdin");
    if (int err = posix_spawn_file_actions_adddup2(&actions, slave.get(), STDOUT_FILENO))
        throw SysError(err, "passing the pseudoterminal to the sandbox helper");
    if (int err = posix_spawn_file_actions_adddup2(&actions, slave.get(), STDERR_FILENO))
        throw SysError(err, "passing the pseudoterminal to the sandbox helper");
    if (int err = posix_spawn_file_actions_adddup2(&actions, specPipe.readSide.get(), specFd))
        throw SysError(err, "passing the spec to the sandbox helper");

    posix_spawnattr_t attr;
    if (int err = posix_spawnattr_init(&attr))
        throw SysError(err, "initializing the sandbox helper's attributes");
    Finally destroyAttr([&] { posix_spawnattr_destroy(&attr); });
    sigset_t allSignals, signalMask;
    sigfillset(&allSignals);
    if (auto inherited = getInheritedProcessContext().signalMask)
        signalMask = *inherited;
    else
        sigemptyset(&signalMask);
    posix_spawnattr_setsigdefault(&attr, &allSignals);
    posix_spawnattr_setsigmask(&attr, &signalMask);
    if (int err = posix_spawnattr_setflags(
            &attr, POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK))
        throw SysError(err, "setting the sandbox helper's attributes");

    auto program = getEnvNonEmpty("_NIX_SANDBOX_HELPER").value_or(NIX_SANDBOX_HELPER);
    char * argv[] = {program.data(), nullptr};
    pid_t child;
    if (int err = posix_spawn(&child, program.c_str(), &actions, &attr, argv, *_NSGetEnviron()))
        throw SysError(err, "starting the sandbox helper %s", PathFmt(program));
    pid = child;

    slave.close();
    specPipe.readSide.close();

    /* A helper that died before reading the spec reports why on the pseudoterminal. */
    try {
        writeFull(specPipe.writeSide.get(), sandboxSpec);
    } catch (SysError &) {
    }
    sandboxSpec.clear();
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
            initLibStore(false);
            /* Settings gated by an experimental feature need it first. */
            if (auto features = get(builtin->settings, "experimental-features"))
                globalConfig.set("experimental-features", *features);
            for (auto & [name, value] : builtin->settings)
                globalConfig.set(name, value);
        }

        runSandboxed(spec);
    } catch (...) {
        handleChildException(true);
        _exit(1);
    }
}

void DarwinDerivationBuilder::cleanupSysVIPCForUser(uid_t uid)
{
    struct IpcsCommand ic;
    size_t ic_size = sizeof(ic);
    // IPC ids to cleanup
    std::vector<int> shm_ids, msg_ids, sem_ids;

    {
        struct shmid_ds shm_ds;
        ic.ipcs_magic = IPCS_MAGIC;
        ic.ipcs_op = IPCS_SHM_ITER;
        ic.ipcs_cursor = 0;
        ic.ipcs_data = &shm_ds;
        ic.ipcs_datalen = sizeof(shm_ds);

        while (true) {
            memset(&shm_ds, 0, sizeof(shm_ds));

            if (sysctlbyname(IPCS_SHM_SYSCTL, &ic, &ic_size, &ic, ic_size) != 0) {
                break;
            }

            if (shm_ds.shm_perm.uid == uid) {
                int shmid = shmget(shm_ds.shm_perm._key, 0, 0);
                if (shmid != -1) {
                    shm_ids.push_back(shmid);
                }
            }
        }
    }

    for (auto id : shm_ids) {
        if (shmctl(id, IPC_RMID, NULL) == 0)
            debug("removed shared memory segment with shmid %d", id);
    }

    {
        struct msqid_ds msg_ds;
        ic.ipcs_magic = IPCS_MAGIC;
        ic.ipcs_op = IPCS_MSG_ITER;
        ic.ipcs_cursor = 0;
        ic.ipcs_data = &msg_ds;
        ic.ipcs_datalen = sizeof(msg_ds);

        while (true) {
            memset(&msg_ds, 0, sizeof(msg_ds));

            if (sysctlbyname(IPCS_MSG_SYSCTL, &ic, &ic_size, &ic, ic_size) != 0) {
                break;
            }

            if (msg_ds.msg_perm.uid == uid) {
                int msgid = msgget(msg_ds.msg_perm._key, 0);
                if (msgid != -1) {
                    msg_ids.push_back(msgid);
                }
            }
        }
    }

    for (auto id : msg_ids) {
        if (msgctl(id, IPC_RMID, NULL) == 0)
            debug("removed message queue with msgid %d", id);
    }

    {
        struct semid_ds sem_ds;
        ic.ipcs_magic = IPCS_MAGIC;
        ic.ipcs_op = IPCS_SEM_ITER;
        ic.ipcs_cursor = 0;
        ic.ipcs_data = &sem_ds;
        ic.ipcs_datalen = sizeof(sem_ds);

        while (true) {
            memset(&sem_ds, 0, sizeof(sem_ds));

            if (sysctlbyname(IPCS_SEM_SYSCTL, &ic, &ic_size, &ic, ic_size) != 0) {
                break;
            }

            if (sem_ds.sem_perm.uid == uid) {
                int semid = semget(sem_ds.sem_perm._key, 0, 0);
                if (semid != -1) {
                    sem_ids.push_back(semid);
                }
            }
        }
    }

    for (auto id : sem_ids) {
        if (semctl(id, 0, IPC_RMID) == 0)
            debug("removed semaphore with semid %d", id);
    }
}

void DarwinDerivationBuilder::killSandbox(bool getStats)
{
    UnixDerivationBuilderImpl::killSandbox(getStats);
    if (buildUser) {
        auto uid = buildUser->getUID();
        cleanupSysVIPCForUser(uid);
    }
}

} // namespace nix
