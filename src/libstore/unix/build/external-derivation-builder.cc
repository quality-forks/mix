#include "nix/util/system-error.hh"
#include "nix/util/logging.hh"

#include "unix-derivation-builder-impl.hh"
#ifdef __linux__
#  include "veneers.hh"
#endif

#include <fcntl.h>
#include <unistd.h>

namespace nix {

namespace {

struct ExternalDerivationBuilder : UnixDerivationBuilderImpl
{
    ExternalBuilder externalBuilder;
#ifdef __linux__
    std::vector<LinuxVeneer> veneers;
#endif

    ExternalDerivationBuilder(
        std::shared_ptr<BuildingStore> store,
        std::shared_ptr<DerivationBuilderCallbacks> miscMethods,
        DerivationBuilderParams params,
        ExternalBuilder externalBuilder)
        : UnixDerivationBuilderImpl(store, miscMethods, std::move(params))
        , externalBuilder(std::move(externalBuilder))
    {
        experimentalFeatureSettings.require(Xp::ExternalBuilders);
    }

#ifdef __linux__
    std::optional<std::pair<std::filesystem::path, Descriptor>>
    inVeneer(const std::filesystem::path & file) override
    {
        for (auto & veneer : veneers) {
            auto relative = file.lexically_relative(veneer.target);
            if (!relative.empty() && *relative.begin() != "..")
                return std::pair{relative, veneer.mount.get()};
        }
        return std::nullopt;
    }

    void releaseVeneers() noexcept
    {
        if (veneers.empty())
            return;
        for (auto & veneer : veneers)
            detachLinuxVeneer(veneer);
        veneers.clear();
    }

    BuilderExit unprepareBuild() override
    {
        /* The veneers outlive the recursive daemon, which opens build files
           through them via inVeneer(). */
        auto builderExit = UnixDerivationBuilderImpl::unprepareBuild();
        releaseVeneers();
        return builderExit;
    }

    void cleanupBuild(bool force) override
    {
        releaseVeneers();
        UnixDerivationBuilderImpl::cleanupBuild(force);
    }
#endif

    std::filesystem::path tmpDirInSandbox() override
    {
        /* In a sandbox, for determinism, always use the same temporary
           directory. */
        return "/build";
    }

    void setBuildTmpDir() override
    {
        tmpDir = topTmpDir / "build";
        createDir(tmpDir, 0700);
    }

    void startChild(Descriptor builderOut) override
    {
        if (drvOptions.getRequiredSystemFeatures(drv).count("recursive-nix"))
            throw Error("'recursive-nix' is not supported yet by external derivation builders");

        auto json = nlohmann::json::object();

        json.emplace("version", 1);
        json.emplace("builder", drv.builder);
        StringRewriter rewrites(inputRewrites);
        {
            auto l = nlohmann::json::array();
            for (auto & i : drv.args)
                l.push_back(rewrites(i));
            json.emplace("args", std::move(l));
        }
        {
            auto j = nlohmann::json::object();
            for (auto & [name, value] : env)
                j.emplace(name, rewrites(value));
            json.emplace("env", std::move(j));
        }
        json.emplace("topTmpDir", topTmpDir.native());
        json.emplace("tmpDir", tmpDir.native());
        json.emplace("tmpDirInSandbox", tmpDirInSandbox().native());
        json.emplace("storeDir", store->storeDir);
        json.emplace("realStoreDir", store->getRealStoreDir().native());
        json.emplace("system", drv.platform);
        StorePathSet manifests = drvOptions.veneers;
        for (auto & [_, manifest] : drvOptions.writableVeneers)
            manifests.insert(manifest);
        {
            auto l = nlohmann::json::array();
            for (auto & i : inputPaths)
                if (!hiddenInputPaths.contains(i))
                    l.push_back(store->printStorePath(i));
            json.emplace("inputPaths", std::move(l));
        }
        {
            auto l = nlohmann::json::object();
            for (auto & i : scratchOutputs)
                l.emplace(i.first, store->printStorePath(i.second));
            json.emplace("outputs", std::move(l));
        }
        /* On Linux as root, Nix mounts each veneer before dropping privileges
           so an unprivileged external builder can bind-mount it and
           builder-rpc-v0 can read files through inVeneer(). Elsewhere, the
           builder writes each veneer itself from the references file. */
        if (!manifests.empty()) {
            createDir(topTmpDir / "veneers", 0755);
            auto l = nlohmann::json::array();
#ifdef __linux__
            const bool preMount = getuid() == 0;
#else
            const bool preMount = false;
#endif
            auto add = [&](const StorePath & manifest, const std::filesystem::path & target, bool writable) {
#ifdef __linux__
                if (preMount) {
                    auto index = veneers.size();
                    auto mounted = mountLinuxVeneer(*store, drvPath, topTmpDir, index, manifest, target, writable);
                    if (writable)
                        idmapLinuxVeneer(
                            mounted.mount.get(),
                            buildUser ? buildUser->getUID() : getuid(),
                            buildUser ? buildUser->getGID() : getgid(),
                            buildUser ? buildUser->getUIDCount() : 1);
                    auto mountPoint = topTmpDir / "veneers" / "mounted" / std::to_string(index);
                    attachLinuxVeneer(mounted.mount.get(), mountPoint);
                    mounted.attached = mountPoint;
                    veneers.push_back(std::move(mounted));
                    l.push_back({
                        {"manifest", store->printStorePath(manifest)},
                        {"target", target.native()},
                        {"writable", writable},
                        {"mounted", mountPoint.native()},
                    });
                    return;
                }
#endif
                auto references = topTmpDir / "veneers" / std::to_string(l.size());
                /* The files of every layer below the manifest take bytes from
                   what that layer refers to. */
                auto & helper = store->getLocalSettings().veneerHelper.get();
                if (!helper)
                    throw Error("'%s' mounts veneers, but 'veneer-helper' is not set", store->printStorePath(drvPath));
                StorePathSet referenced;
                auto layers = runProgram(*helper, false, {"veneer", "layers", store->toRealPath(manifest).native()});
                for (auto & layer : tokenizeString<Strings>(layers, "\n"))
                    for (auto & reference :
                         store->queryReferences(StorePath(std::filesystem::path(layer).filename().string())))
                        referenced.insert(reference);
                std::string listed;
                for (auto & reference : referenced)
                    listed += store->printStorePath(reference) + "\n";
                writeFile(references, listed);
                l.push_back({
                    {"manifest", store->printStorePath(manifest)},
                    {"target", target.native()},
                    {"writable", writable},
                    {"references", references.native()},
                });
            };
            for (auto & manifest : drvOptions.veneers)
                add(manifest, store->printStorePath(manifest), false);
            for (auto & [dir, manifest] : drvOptions.writableVeneers)
                add(manifest, tmpDirInSandbox() / dir, true);
            json.emplace("veneers", std::move(l));
        }

        // TODO(cole-h): writing this to stdin is too much effort right now, if we want to revisit
        // that, see this comment by Eelco about how to make it not suck:
        // https://github.com/DeterminateSystems/nix-src/pull/141#discussion_r2205493257
        auto jsonFile = std::filesystem::path{topTmpDir} / "build.json";
        writeFile(jsonFile, json.dump());

        auto slave = openRawSlave();
        AutoCloseFD devNull = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (!devNull)
            throw SysError("opening /dev/null");
        std::vector<FdRedirection> fds{
            {devNull.get(), STDIN_FILENO},
            {slave.get(), STDOUT_FILENO},
            {slave.get(), STDERR_FILENO},
        };

        chownToBuilder(topTmpDir);

        OsStrings args(externalBuilder.args.begin(), externalBuilder.args.end());
        args.push_back(jsonFile.native());
        debug("executing external builder: %s %s", PathFmt(externalBuilder.program), concatStringsSep(" ", args));

        pid = spawnProgram(
            {
                .program = externalBuilder.program,
                .lookupPath = false,
                .args = std::move(args),
                .uid = buildUser ? std::optional(buildUser->getUID()) : std::nullopt,
                .gid = buildUser ? std::optional(buildUser->getGID()) : std::nullopt,
                .groups = buildUser ? buildUser->getSupplementaryGIDs() : std::vector<gid_t>{},
                .chdir = tmpDir,
                .setSid = true,
                .restoreMounts = false,
            },
            fds);
    }
};

} // namespace

DerivationBuilderUnique makeExternalDerivationBuilder(
    std::shared_ptr<BuildingStore> store,
    std::shared_ptr<DerivationBuilderCallbacks> miscMethods,
    DerivationBuilderParams params,
    const ExternalBuilder & handler)
{
    return DerivationBuilderUnique(new ExternalDerivationBuilder(store, miscMethods, std::move(params), handler));
}

} // namespace nix
