#include "license_heartbeat.h"
#include "license_heartbeat_ipc.h"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <new>
#include <poll.h>
#include <thread>
#include <sys/socket.h>
#include <unistd.h>

struct license_hb_context {
    int fd = -1;
    uint32_t interval_ms = 5000;
    uint32_t max_consecutive_failures = 5;

    /* IPC is used only by the library-owned heartbeat worker. */
    std::mutex io_mutex;

    std::thread worker;
    std::atomic<bool> started{false};
    std::atomic<bool> stop_requested{false};
    std::atomic<bool> failed{false};

    std::mutex wait_mutex;
    std::condition_variable wait_cv;
};

namespace {
constexpr int kIpcWaitTimeoutMs = 35000; // Slightly above Loader's 30s TCP timeout.

int init_internal(
    const license_hb_options_t *options,
    license_hb_context_t **out_context)
{
    if (!out_context || !options)
        return LICENSE_HB_ERROR;

    *out_context = nullptr;

    if (options->struct_size < sizeof(license_hb_options_t))
        return LICENSE_HB_ERROR;

    // Configuration validation
    if (options->enabled != 0 && options->enabled != 1)
        return LICENSE_HB_ERROR;

    if (options->interval_ms < 1000 ||
        options->interval_ms > 120000)
        return LICENSE_HB_ERROR;

    if (options->max_consecutive_failures < 1 ||
        options->max_consecutive_failures > 100)
        return LICENSE_HB_ERROR;

    // Explicit configuration can disable heartbeat.
    if (!options->enabled)
        return LICENSE_HB_DISABLED;

    // Preserve existing environment-based controls.
    const char* skip = std::getenv("LIC_SKIP_HB");
    if (skip && skip[0] == '1')
        return LICENSE_HB_DISABLED;

    const char* product_enabled = std::getenv("LIC_HB_PRODUCT");
    if (!product_enabled || product_enabled[0] != '1')
        return LICENSE_HB_DISABLED;

    const char* fd_text = std::getenv("LIC_HB_IPC_FD");
    if (!fd_text || !*fd_text)
        return LICENSE_HB_ERROR;

    char* end = nullptr;
    errno = 0;

    const long inherited_fd = std::strtol(fd_text, &end, 10);

    if (errno != 0 ||
        end == fd_text ||
        *end != '\0' ||
        inherited_fd < 0 ||
        inherited_fd > 0x7fffffff)
        return LICENSE_HB_ERROR;

    int socket_type = 0;
    socklen_t socket_type_len = sizeof(socket_type);

    if (::getsockopt(
            static_cast<int>(inherited_fd),
            SOL_SOCKET,
            SO_TYPE,
            &socket_type,
            &socket_type_len) != 0 ||
        socket_type != SOCK_SEQPACKET)
        return LICENSE_HB_ERROR;

    auto* context = new (std::nothrow) license_hb_context();

    if (!context)
        return LICENSE_HB_ERROR;

    context->fd = static_cast<int>(inherited_fd);
    context->interval_ms = options->interval_ms;
    context->max_consecutive_failures =
        options->max_consecutive_failures;

    *out_context = context;

    // Prevent accidental reuse of the inherited descriptor.
    ::unsetenv("LIC_HB_IPC_FD");

    return LICENSE_HB_OK;
}

uint32_t configured_interval_ms() {
    const char* value = std::getenv("LIC_HB_MS");
    if (!value || !*value) return 5000;

    char* end = nullptr;
    errno = 0;
    const long parsed = std::strtol(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' || parsed < 1000 || parsed > 120000)
        return 5000;
    return static_cast<uint32_t>(parsed);
}

bool wait_readable(int fd) {
    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLIN;

    int remaining = kIpcWaitTimeoutMs;
    while (remaining > 0) {
        const int slice = remaining > 1000 ? 1000 : remaining;
        const int rc = ::poll(&pfd, 1, slice);
        if (rc > 0) return (pfd.revents & POLLIN) != 0;
        if (rc == 0) {
            remaining -= slice;
            continue;
        }
        if (errno == EINTR) continue;
        return false;
    }
    errno = ETIMEDOUT;
    return false;
}

/* One IPC heartbeat transaction. VSL does not schedule individual ticks. */
int perform_tick(license_hb_context_t *context) {
    if (!context || context->fd < 0) return LICENSE_HB_ERROR;

    std::lock_guard<std::mutex> lock(context->io_mutex);

    if (context->stop_requested.load()) return LICENSE_HB_ERROR;

    const uint8_t request = LICENSE_HB_IPC_TICK_REQUEST;
    const ssize_t sent = ::send(context->fd, &request, sizeof(request), MSG_NOSIGNAL);
    if (sent != static_cast<ssize_t>(sizeof(request))) return LICENSE_HB_ERROR;

    if (!wait_readable(context->fd)) {
        return context->stop_requested.load() ? LICENSE_HB_ERROR : LICENSE_HB_RETRY;
    }

    uint8_t response = 0;
    const ssize_t received = ::recv(context->fd, &response, sizeof(response), 0);
    if (received != static_cast<ssize_t>(sizeof(response))) return LICENSE_HB_ERROR;

    if (response == LICENSE_HB_IPC_TICK_SUCCESS) return LICENSE_HB_OK;
    if (response == LICENSE_HB_IPC_TICK_FAILURE) return LICENSE_HB_RETRY;
    return LICENSE_HB_ERROR;
}

void heartbeat_worker(license_hb_context_t *context) noexcept {
    using clock = std::chrono::steady_clock;

    const auto interval = std::chrono::milliseconds(context->interval_ms);
    auto next_tick = clock::now() + interval; // first tick after configured interval

    unsigned consecutive_failures = 0;
    const unsigned max_failures = context->max_consecutive_failures;

    while (!context->stop_requested.load()) {
        {
            std::unique_lock<std::mutex> lock(context->wait_mutex);
            context->wait_cv.wait_until(
                lock, next_tick,
                [context] { return context->stop_requested.load(); });
        }

        if (context->stop_requested.load()) break;

        const int tick_rc = perform_tick(context);

        if (context->stop_requested.load()) break;

        if (tick_rc == LICENSE_HB_OK) {
            consecutive_failures = 0;
        } else {
            ++consecutive_failures;

            if (tick_rc == LICENSE_HB_ERROR ||
                consecutive_failures >= max_failures) {
                context->failed.store(true);
                break;
            }
        }

        next_tick += interval;
        const auto now = clock::now();
        if (next_tick <= now) next_tick = now + interval;
    }
}
} // namespace
/*
extern "C" int license_hb_init(license_hb_context_t **out_context) {
    if (!out_context) return LICENSE_HB_ERROR;
    *out_context = nullptr;

    const char* skip = std::getenv("LIC_SKIP_HB");
    if (skip && skip[0] == '1') return LICENSE_HB_DISABLED;

    const char* enabled = std::getenv("LIC_HB_PRODUCT");
    if (!enabled || enabled[0] != '1') return LICENSE_HB_DISABLED;

    const char* fd_text = std::getenv("LIC_HB_IPC_FD");
    if (!fd_text || !*fd_text) return LICENSE_HB_ERROR;

    char* end = nullptr;
    errno = 0;
    const long inherited_fd = std::strtol(fd_text, &end, 10);
    if (errno != 0 || end == fd_text || *end != '\0' || inherited_fd < 0 || inherited_fd > 0x7fffffff)
        return LICENSE_HB_ERROR;

    int socket_type = 0;
    socklen_t socket_type_len = sizeof(socket_type);
    if (::getsockopt(static_cast<int>(inherited_fd), SOL_SOCKET, SO_TYPE,
                     &socket_type, &socket_type_len) != 0 || socket_type != SOCK_SEQPACKET)
        return LICENSE_HB_ERROR;

    auto* context = new (std::nothrow) license_hb_context();
    if (!context) return LICENSE_HB_ERROR;

    // The library takes ownership of the inherited Child-side endpoint. 
    context->fd = static_cast<int>(inherited_fd);
    context->interval_ms = configured_interval_ms();
    *out_context = context;

    // Prevent a second accidental initialization from reusing the same FD.
    ::unsetenv("LIC_HB_IPC_FD");
    return LICENSE_HB_OK;
}
*/

extern "C" int license_hb_start(license_hb_context_t *context) {
    if (!context || context->fd < 0) return LICENSE_HB_ERROR;

    bool expected = false;
    if (!context->started.compare_exchange_strong(expected, true))
        return LICENSE_HB_OK; // already started; do not create a second worker

    try {
        context->worker = std::thread(heartbeat_worker, context);
    } catch (...) {
        context->started.store(false);
        return LICENSE_HB_ERROR;
    }

    return LICENSE_HB_OK;
}

extern "C" int license_hb_failed(const license_hb_context_t *context) {
    if (!context) return 1;
    return context->failed.load() ? 1 : 0;
}

extern "C" void license_hb_shutdown(license_hb_context_t *context) {
    if (!context) return;

    context->stop_requested.store(true);
    context->wait_cv.notify_all();

    /* Wake poll()/recv() if the worker is waiting for the Loader's response.
     * Keep the FD open until after join so it cannot be recycled while in use. */
    if (context->fd >= 0)
        ::shutdown(context->fd, SHUT_RDWR);

    if (context->worker.joinable())
        context->worker.join();

    if (context->fd >= 0) {
        ::close(context->fd);
        context->fd = -1;
    }

    delete context;
}

extern "C" int license_hb_init_ex(
    const license_hb_options_t *options,
    license_hb_context_t **out_context)
{
    return init_internal(options, out_context);
}

extern "C" int license_hb_init(
    license_hb_context_t **out_context)
{
    license_hb_options_t options{};

    options.struct_size = sizeof(options);
    options.interval_ms = configured_interval_ms();
    options.max_consecutive_failures = 5;
    options.enabled = 1;

    return init_internal(&options, out_context);
}
