#ifndef LICENSE_HEARTBEAT_H
#define LICENSE_HEARTBEAT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct license_hb_context license_hb_context_t;

enum license_hb_result {
    LICENSE_HB_OK       = 0,
    LICENSE_HB_DISABLED = 1,   /* LIC_SKIP_HB=1: diagnostic mode */
    LICENSE_HB_RETRY    = 2,   /* this heartbeat attempt failed; caller may retry */
    LICENSE_HB_ERROR   = -1    /* invalid context or local IPC failure */
};

/* ---- Direct mode (LIC_HB_DIRECT=1): used by client_loader only ----
 * The loader child passes this to the SDK before calling the product entry.
 * After that the SDK is the ONLY owner of the server connection.
 */
#define LICENSE_HB_HANDOFF_ABI 1u

/* sig_len: in = capacity of sig, out = signature length. Returns 1 on success. */
typedef int (*license_hb_sign_fn)(void *user, const uint8_t *msg, size_t msg_len,
                                  uint8_t *sig, size_t *sig_len);

typedef struct license_hb_handoff {
    uint32_t abi_version;
    uint32_t struct_size;
    int      sock_fd;             /* authenticated TCP connection */
    int      report_fd;           /* results are reported to the loader here */
    uint64_t next_seq;            /* host byte order */
    uint8_t  challenge[32];
    const uint8_t *server_pub_der;
    size_t   server_pub_der_len;
    license_hb_sign_fn sign;
    void    *sign_user;
} license_hb_handoff_t;

typedef struct license_hb_options {
    uint32_t struct_size;
    uint32_t interval_ms;
    uint32_t max_consecutive_failures;
    int enabled;
} license_hb_options_t;

int license_hb_init_ex(
    const license_hb_options_t *options,
    license_hb_context_t **out_context
);

__attribute__((visibility("default")))
int license_hb_attach(const license_hb_handoff_t *handoff);

/*
 * Consumes LIC_HB_IPC_FD inherited from client_loader.
 * Returns LICENSE_HB_OK on success, LICENSE_HB_DISABLED when heartbeat is
 * disabled by configuration, or LICENSE_HB_ERROR on setup failure.
 */
int license_hb_init(license_hb_context_t **out_context);

/*
 * Starts the heartbeat worker owned by this shared library.
 * The library creates and manages its own background thread. VSL must not
 * create a separate heartbeat thread or call an individual tick function.
 * Returns LICENSE_HB_OK on success, LICENSE_HB_ERROR on failure.
 * Calling this more than once for the same context is harmless.
 */
int license_hb_start(license_hb_context_t *context);

/*
 * Returns 1 if the background heartbeat has permanently failed, otherwise 0.
 * Call only with a valid context returned by license_hb_init().
 */
int license_hb_failed(const license_hb_context_t *context);

/*
 * Stops and joins the library-owned heartbeat thread, closes its IPC endpoint,
 * and releases the context. Call from a thread other than the heartbeat worker.
 */
void license_hb_shutdown(license_hb_context_t *context);

#ifdef __cplusplus
}
#endif

#endif /* LICENSE_HEARTBEAT_H */

