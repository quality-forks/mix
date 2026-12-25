#pragma once

#include "nix/store/local-store.hh"
#include "nix/util/file-descriptor.hh"

#include <filesystem>
#include <vector>

namespace nix {

/**
 * A veneer of `__veneers`, the overlay moved onto `target`, and a shared lock
 * on its metadata tree, which the veneer cache evicts only once no build holds
 * it. The overlay closes first.
 */
struct LinuxVeneer
{
    std::filesystem::path target;
    bool writable;
    std::vector<AutoCloseFD> locks;
    AutoCloseFD mount;
    std::filesystem::path attached;
};

LinuxVeneer mountLinuxVeneer(
    BuildingStore & store,
    const StorePath & drvPath,
    const std::filesystem::path & topTmpDir,
    size_t index,
    const StorePath & manifest,
    const std::filesystem::path & target,
    bool writable);

void idmapLinuxVeneer(Descriptor mountFd, uid_t uid, gid_t gid, uint32_t count);

void attachLinuxVeneer(Descriptor mountFd, const std::filesystem::path & mountPoint);

void detachLinuxVeneer(LinuxVeneer & veneer) noexcept;

} // namespace nix
