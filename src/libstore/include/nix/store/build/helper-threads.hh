#pragma once
///@file

#include "nix/util/async.hh"

#include <boost/asio/thread_pool.hpp>

namespace nix {

/**
 * A thread of a set that never exit, reserved for one piece of goal
 * work until destroyed.
 *
 * A thread that starts or exits holds mimalloc's heap lock for a moment,
 * and a fork in that moment leaves the lock held in the child. A builtin
 * builder's child then hangs on its first thread, as `builtin:fetchurl`'s
 * curl thread did. The threads start on the thread that reserves them,
 * which waits until mimalloc set the new one up, and a builder's
 * parent-death signal never fires early because its thread never exits.
 */
class HelperThread
{
public:
    HelperThread();
    HelperThread(const HelperThread &) = delete;
    HelperThread & operator=(const HelperThread &) = delete;
    ~HelperThread();

    asio::thread_pool::executor_type executor() const;
};

/**
 * Run the blocking function @p f on a helper thread, as @ref runBlocking
 * does. The awaiting coroutine resumes only once @p f has returned or
 * thrown, cancelled or not, so @p f may refer to the coroutine's locals.
 */
template<typename F>
asio::awaitable<std::invoke_result_t<F>> runOnHelperThread(F f)
{
    using R = std::invoke_result_t<F>;
    HelperThread thread;
    /* `co_spawn` needs a result type it can default-construct. */
    if constexpr (std::is_void_v<R>)
        co_await runBlocking(thread.executor(), std::move(f));
    else
        co_return std::move(*co_await runBlocking(thread.executor(), [&f] { return std::optional<R>(f()); }));
}

} // namespace nix
