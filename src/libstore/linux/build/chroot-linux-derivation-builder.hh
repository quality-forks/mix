#pragma once

#include "chroot-derivation-builder.hh"
#include "linux-derivation-builder.hh"
#include "veneers.hh"

namespace nix {

struct ChrootLinuxDerivationBuilder : ChrootDerivationBuilder, LinuxDerivationBuilder
{
    /**
     * Pipe for synchronising updates to the builder namespaces.
     */
    Pipe userNamespaceSync;

    /**
     * The process that clones the builder into its namespaces, and the
     * pipe it sends the builder's pid on.
     */
    Pid helper;
    Pipe sendPid;

    /**
     * The mount namespace and user namespace of the builder, used to add additional
     * paths to the sandbox as a result of recursive Nix calls.
     */
    AutoCloseFD sandboxMountNamespace;
    AutoCloseFD sandboxUserNamespace;

    /**
     * On Linux, whether we're doing the build in its own user
     * namespace.
     */
    bool usingUserNamespace = true;

    /**
     * The cgroup of the builder, if any.
     */
    std::optional<std::filesystem::path> cgroup;

    std::optional<std::pair<std::filesystem::path, Descriptor>> inVeneer(const std::filesystem::path & file) override;

    using Veneer = LinuxVeneer;

    std::vector<Veneer> veneers;

    ChrootLinuxDerivationBuilder(
        std::shared_ptr<BuildingStore> store,
        std::shared_ptr<DerivationBuilderCallbacks> miscMethods,
        DerivationBuilderParams params)
        : UnixDerivationBuilderImpl{store, miscMethods, params}
        , ChrootDerivationBuilder{store, miscMethods, params}
        , LinuxDerivationBuilder{store, miscMethods, params}
    {
    }

    uid_t sandboxUid();

    gid_t sandboxGid() override;

    std::unique_ptr<UserLock> getBuildUser() override;

    void prepareUser() override;

    void prepareSandbox() override;

    Veneer mountVeneer(const StorePath & manifest, const std::filesystem::path & target, bool writable);

    void startChild(Descriptor builderOut) override;

    void awaitSetup(Descriptor builderOut) override;

    BuilderExit unprepareBuild() override;

    void killSandbox(bool getStats) override;

    void addDependencyImpl(const StorePath & path) override;
};

} // namespace nix
