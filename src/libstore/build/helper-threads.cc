#include "nix/store/build/helper-threads.hh"

#include <algorithm>
#include <condition_variable>
#include <mutex>
#include <thread>

namespace nix {

namespace {

struct HelperThreads
{
    asio::thread_pool pool{0};
    std::mutex lock;
    size_t busy = 0;
    size_t threads = 0;
    /* Each thread holds a mimalloc heap of its own for good, so a burst of
       goals must not size the pool. No helper work waits on other helper
       work, so work past the bound only waits for a thread. */
    const size_t maxThreads = std::max<size_t>(32, 4 * std::thread::hardware_concurrency());

    void reserve()
    {
        std::unique_lock guard(lock);
        if (++busy <= threads || threads >= maxThreads)
            return;
        threads++;

        std::mutex readyLock;
        std::condition_variable readyChanged;
        bool ready = false;

        std::thread([&] {
            /* The first allocation sets up the thread's mimalloc heap, and
               a new-expression's allocation may be elided. */
            ::operator delete(::operator new(1));
            {
                std::lock_guard readyGuard(readyLock);
                ready = true;
                readyChanged.notify_one();
            }
            pool.attach();
        }).detach();

        guard.unlock();
        std::unique_lock readyGuard(readyLock);
        readyChanged.wait(readyGuard, [&] { return ready; });
    }

    void release()
    {
        std::lock_guard guard(lock);
        busy--;
    }
};

HelperThreads & helperThreads()
{
    /* Leaked, so exiting never destroys the pool under its threads. */
    static HelperThreads & threads = *new HelperThreads;
    return threads;
}

} // namespace

HelperThread::HelperThread()
{
    helperThreads().reserve();
}

HelperThread::~HelperThread()
{
    helperThreads().release();
}

asio::thread_pool::executor_type HelperThread::executor() const
{
    return helperThreads().pool.get_executor();
}

} // namespace nix
