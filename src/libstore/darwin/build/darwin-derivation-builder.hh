#pragma once

#include "unix-derivation-builder-impl.hh"

namespace nix {

struct DarwinDerivationBuilder : UnixDerivationBuilderImpl
{
    PathsInChroot pathsInChroot;

    /**
     * Whether full sandboxing is enabled. Note that macOS builds
     * always have *some* sandboxing (see sandbox-minimal.sb).
     */
    bool useSandbox;

    /**
     * The spec the sandbox helper reads, made by `prepareChild`.
     */
    std::string sandboxSpec;

    AutoCloseFD slave;

    DarwinDerivationBuilder(
        std::shared_ptr<BuildingStore> store,
        std::shared_ptr<DerivationBuilderCallbacks> miscMethods,
        DerivationBuilderParams params,
        bool useSandbox)
        : UnixDerivationBuilderImpl(store, miscMethods, std::move(params))
        , useSandbox(useSandbox)
    {
    }

    void prepareSandbox() override;

    std::string makeSandboxProfile();

    void prepareChild() override;

    /**
     * Spawns nix-sandbox-helper, which sets up the build user and the
     * sandbox in its own process. A forked child of the multithreaded
     * daemon may only make async-signal-safe calls, and mimalloc's heap
     * in that child is corrupt when another thread was allocating at
     * the fork (microsoft/mimalloc#1456).
     */
    void startChild() override;

    /**
     * Cleans up all System V IPC objects owned by the specified user.
     *
     * On Darwin, IPC objects (shared memory segments, message queues, and semaphore)
     * can persist after the build user's processes are killed, since there are no IPC namespaces
     * like on Linux. This can exhaust kernel IPC limits over time.
     *
     * Uses sysctl to enumerate and remove all IPC objects owned by the given UID.
     */
    void cleanupSysVIPCForUser(uid_t uid);

    void killSandbox(bool getStats) override;
};

} // namespace nix
