#define _GNU_SOURCE
#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <memory>
#include <set>
#include <map>
#include <string>
#include <cstring>
#include <cerrno>
#include <ctime>
#include <chrono>
#include <thread>
#include <atomic>
#include <poll.h>
#include <mutex>
#include <filesystem>
#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>
#include <sched.h>
#include <dirent.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/x509.h>
#include <openssl/sha.h>
#include <openssl/kdf.h>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <malloc.h>
#include <nlohmann/json.hpp>
#include <openssl/err.h>
#include "watchdog.hpp"
#include "vsl_library.h"
#include "ephemeral_identity.hpp"
#include "license_heartbeat_ipc.h"
#include "dynamic_fingerprint.hpp"

namespace fs = std::filesystem;
using json = nlohmann::json;

enum MsgType : uint8_t {
    MSG_CHALLENGE_REQ  = 1,
    MSG_CHALLENGE_RESP = 2,
    MSG_AUTH_EXEC_REQ  = 3,
    MSG_AUTH_EXEC_RESP = 4,
    MSG_RATCHET_REQ    = 5,
    MSG_RATCHET_RESP   = 6,
    MSG_DEP_REQ        = 7,
    MSG_DEP_RESP       = 8,
    MSG_KEY_EXCH_REQ   = 9,
    MSG_KEY_EXCH_RESP  = 10,
    MSG_SECURITY_EVENT = 11,
    MSG_PROD_SLCT_REQ  = 12,
    MSG_PROD_SLCT_RESP = 13,
    MSG_BENCH_MODE_REQ = 14,
    MSG_BENCH_EXEC_REQ = 15,
    MSG_BENCH_MODE_RESP = 16
};

// v6 benchmark profile flags. The server must be rebuilt with
// --allow-benchmark-modes before any non-default profile is accepted.
static constexpr uint8_t BENCH_F_KEY_EXCHANGE = 0x01;
static constexpr uint8_t BENCH_F_AUTH         = 0x02;
static constexpr uint8_t BENCH_F_IS_SO        = 0x04;
static constexpr uint8_t BENCH_F_MEMFD        = 0x08;
static constexpr uint8_t BENCH_F_DEPS_LOCAL   = 0x10;
static constexpr uint8_t BENCH_F_DEFAULT      = BENCH_F_KEY_EXCHANGE | BENCH_F_AUTH |
                                                BENCH_F_IS_SO | BENCH_F_MEMFD;

static int HB_INTERVAL_MS = 5000;          // Aligned with server HB_EXPECTED_INTERVAL_MS (5000ms); override via LIC_HB_MS
static const int SESSION_LEASE_MS = 15000; // Local backup lease if server becomes unreachable
// Note (from s): a more precise lease can be derived as
// (HB_INTERVAL_MS + socket_timeout_ms) * HB_FAIL_KILL + margin
static const int MAX_DEP_RETRIES = 3;      // Retry attempts on hash/signature mismatch

static int64_t steady_ms_now() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

// ---------------------------------------------------------------------------
// Diagnostic performance instrumentation.
// Enabled only with LIC_PERF=1. Timers are process-local and report to stderr.
// They do not measure VSL's internal packet-processing path.
// ---------------------------------------------------------------------------
static bool g_perf_enabled = false;

static bool env_flag(const char* name, bool default_value = false) {
    const char* value = std::getenv(name);
    if (!value || !*value) return default_value;
    if (value[0] == '1' || value[0] == 'y' || value[0] == 'Y' ||
        value[0] == 't' || value[0] == 'T') return true;
    if (value[0] == '0' || value[0] == 'n' || value[0] == 'N' ||
        value[0] == 'f' || value[0] == 'F') return false;
    return default_value;
}

class PerfScope {
public:
    explicit PerfScope(const char* name)
        : name_(name), enabled_(g_perf_enabled), start_(Clock::now()) {}

    PerfScope(const PerfScope&) = delete;
    PerfScope& operator=(const PerfScope&) = delete;

    void cancel() { enabled_ = false; }

    void stop() {
        if (!enabled_) return;
        const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
            Clock::now() - start_).count();
        std::fprintf(stderr, "[PERF] pid=%ld stage=%s elapsed_us=%lld\n",
                     static_cast<long>(getpid()), name_, static_cast<long long>(elapsed));
        enabled_ = false;
    }

    ~PerfScope() { stop(); }

private:
    using Clock = std::chrono::steady_clock;
    const char* name_;
    bool enabled_;
    Clock::time_point start_;
};

#define LIC_JOIN2(a, b) a##b
#define LIC_JOIN(a, b) LIC_JOIN2(a, b)
#define LIC_PERF_SCOPE(name) PerfScope LIC_JOIN(lic_perf_scope_, __LINE__)(name)

// Per-session AEAD key derived via X25519 ECDH
uint8_t SESSION_AEAD_KEY[32] = {};
bool session_key_ready = false;

uint64_t to_be64(uint64_t val) {
    return ((uint64_t)htonl(val & 0xFFFFFFFFULL) << 32) | htonl(val >> 32);
}

uint64_t from_be64(uint64_t val) {
    return ((uint64_t)ntohl(val & 0xFFFFFFFFULL) << 32) | ntohl(val >> 32);
}

std::string basename_str(const std::string& path) {
    size_t pos = path.find_last_of('/');
    if (pos == std::string::npos) return path;
    return path.substr(pos + 1);
}

#include <string>
#include <sstream>
#include <iomanip>

static std::string bytes_to_hex(const uint8_t* data, size_t len) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i) {
        oss << std::setw(2) << static_cast<unsigned>(data[i]);
    }
    return oss.str();
}

bool send_all(int sock, const void* buf, size_t len) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    while (len > 0) {
        ssize_t n = send(sock, p, len, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n;
        len -= n;
    }
    return true;
}

bool recv_all(int sock, void* buf, size_t len) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    while (len > 0) {
        ssize_t n = recv(sock, p, len, MSG_WAITALL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n;
        len -= n;
    }
    return true;
}

// =========================================================================
// AES-256-GCM Authenticated Encryption / Decryption
// =========================================================================
bool aead_encrypt(const uint8_t key[32],
                  const std::vector<uint8_t>& plaintext,
                  uint8_t out_iv[12],
                  uint8_t out_tag[16],
                  std::vector<uint8_t>& out_ciphertext) {
    if (RAND_bytes(out_iv, 12) != 1) return false;
    out_ciphertext.resize(plaintext.size());
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int len = 0, total = 0;
    bool ok = false;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, out_iv) == 1 &&
        EVP_EncryptUpdate(ctx, out_ciphertext.data(), &len,
                          plaintext.data(), static_cast<int>(plaintext.size())) == 1) {
        total = len;
        if (EVP_EncryptFinal_ex(ctx, out_ciphertext.data() + total, &len) == 1) {
            total += len;
            out_ciphertext.resize(static_cast<size_t>(total));
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out_tag) == 1)
                ok = true;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool aead_decrypt(const uint8_t key[32],
                  const uint8_t iv[12],
                  const uint8_t tag[16],
                  const std::vector<uint8_t>& ciphertext,
                  std::vector<uint8_t>& plaintext_out) {
    LIC_PERF_SCOPE("aead_decrypt");
    plaintext_out.resize(ciphertext.size());
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int len = 0, total = 0;
    bool ok = false;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
        EVP_DecryptInit_ex(ctx, nullptr, nullptr, key, iv) == 1 &&
        EVP_DecryptUpdate(ctx, plaintext_out.data(), &len,
                          ciphertext.data(), static_cast<int>(ciphertext.size())) == 1) {
        total = len;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                const_cast<uint8_t*>(tag)) == 1 &&
            EVP_DecryptFinal_ex(ctx, plaintext_out.data() + total, &len) == 1) {
            total += len;
            plaintext_out.resize(static_cast<size_t>(total));
            ok = true;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) plaintext_out.clear();
    return ok;
}

// =========================================================================
// X25519 Ephemeral ECDH + HKDF-SHA256
// =========================================================================
bool x25519_keygen(uint8_t pub_out[32], EVP_PKEY** priv_out) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    if (!ctx) return false;
    EVP_PKEY* pkey = nullptr;
    bool ok = false;
    if (EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_keygen(ctx, &pkey) == 1) {
        size_t len = 32;
        if (EVP_PKEY_get_raw_public_key(pkey, pub_out, &len) == 1 && len == 32) {
            *priv_out = pkey;
            ok = true;
        } else {
            EVP_PKEY_free(pkey);
        }
    }
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

bool x25519_derive(EVP_PKEY* my_priv, const uint8_t peer_pub[32],
                   const uint8_t* info, size_t info_len,
                   uint8_t out_key[32]) {
    EVP_PKEY* peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer_pub, 32);
    if (!peer) return false;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(my_priv, nullptr);
    bool ok = false;
    uint8_t shared[32];
    size_t shared_len = sizeof(shared);
    if (ctx && EVP_PKEY_derive_init(ctx) == 1 &&
        EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
        EVP_PKEY_derive(ctx, shared, &shared_len) == 1 && shared_len == 32) {
        EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
        size_t out_len = 32;
        if (kctx && EVP_PKEY_derive_init(kctx) == 1 &&
            EVP_PKEY_CTX_set_hkdf_md(kctx, EVP_sha256()) == 1 &&
            EVP_PKEY_CTX_set1_hkdf_salt(kctx, (const unsigned char*)"lic-session-v1", 14) == 1 &&
            EVP_PKEY_CTX_set1_hkdf_key(kctx, shared, 32) == 1 &&
            EVP_PKEY_CTX_add1_hkdf_info(kctx, info, static_cast<int>(info_len)) == 1 &&
            EVP_PKEY_derive(kctx, out_key, &out_len) == 1 && out_len == 32) {
            ok = true;
        }
        if (kctx) EVP_PKEY_CTX_free(kctx);
    }
    OPENSSL_cleanse(shared, sizeof(shared));
    if (ctx) EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    return ok;
}

bool verify_server_signature(EVP_PKEY* srv_pub, const std::vector<uint8_t>& msg, const std::vector<uint8_t>& sig) {
    LIC_PERF_SCOPE("server_signature_verify");
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    bool ok = false;
    if (EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, srv_pub) == 1) {
        EVP_DigestVerifyUpdate(ctx, msg.data(), msg.size());
        if (EVP_DigestVerifyFinal(ctx, sig.data(), sig.size()) == 1) ok = true;
    }
    EVP_MD_CTX_free(ctx);
    return ok;
}

// =========================================================================
// Prerequisite Check & Template-Driven Release Structures
// =========================================================================
// Keep client prerequisites loaded in the GLOBAL namespace for the lifetime
// of the loader. The child created by fork() inherits these loaded DSOs.
// This matters for release libraries that use a prerequisite's symbols but
// omit that prerequisite from their own DT_NEEDED list (e.g. libpfcp_utils).
//
// WARNING (from s-version analysis):
// Performing a real dlopen() here (before fork) runs static constructors and
// may start threads that are NOT copied by fork(). The child can then inherit
// a half-dead library (locks held, thread pools marked alive). That manifests
// as PFCP stalls / swinging PPS rather than a clean startup cost.
// Prefer resolving system libraries by path search only when possible; if
// dlopen is required for symbol verification, keep the set of pre-fork
// prerequisites minimal and well-understood.
static std::vector<void*> g_client_prerequisite_handles;

bool lib_available_on_system(const std::string& soname) {
    dlerror();
    void* h = dlopen(soname.c_str(), RTLD_NOW | RTLD_GLOBAL);
    if (!h) {
        const char* err = dlerror();
        std::cerr << "[-] Cannot load client prerequisite " << soname
                  << ": " << (err ? err : "unknown dlopen error") << "\n";
        return false;
    }

    // Verify the exact Protobuf C++ ABI symbol required by libpfcp_utils.so.0,
    // and report which on-disk library supplied it.
    if (soname == "libprotobuf.so.23") {
        static constexpr const char* required_symbol =
            "_ZNK6google8protobuf7Message11GetTypeNameB5cxx11Ev";
        dlerror();
        void* sym = dlsym(h, required_symbol);
        const char* sym_err = dlerror();
        if (sym_err || !sym) {
            std::cerr << "[-] " << soname << " does not export the required symbol "
                      << required_symbol << ": "
                      << (sym_err ? sym_err : "symbol not found") << "\n";
            dlclose(h);
            return false;
        }

        Dl_info info{};
        if (dladdr(sym, &info) != 0 && info.dli_fname) {
            std::cout << "[PREREQ] Protobuf symbol provider: "
                      << info.dli_fname << "\n";
        }
    }

    // Do not dlclose(): RTLD_GLOBAL plus a retained handle keeps symbols
    // available to the later memfd-loaded release objects and their children.
    g_client_prerequisite_handles.push_back(h);
    return true;
}

static void report_worker_exit(int status) {
    if (WIFEXITED(status)) {
        std::cout << "[*] Protected product exited: exit_code="
                  << WEXITSTATUS(status) << "\n";
    } else if (WIFSIGNALED(status)) {
        std::cout << "[*] Protected product terminated: signal="
                  << WTERMSIG(status) << "\n";
    } else {
        std::cout << "[*] Protected product changed state: wait_status=0x"
                  << std::hex << status << std::dec << "\n";
    }
}

struct ServerFileSpec {
    int id = 0;
    std::string path;
    std::string type;         // "shared_library" or "configuration"
    std::string install_path; // required for "configuration"
};

struct ExecutionSpec {
    std::string library;
    std::string entry_symbol;
    std::vector<std::string> arguments;
    int dlopen_flags = RTLD_NOW | RTLD_GLOBAL;
};

struct MemfdLibEntry {
    std::string relative_path;
    std::string soname;
    int mem_fd = -1;
    std::string disk_path; // used only when LIC_MEMFD=0
};

struct MemfdCfgEntry {
    std::string relative_path;
    std::string install_path;
    int mem_fd = -1;
    std::string disk_path; // used only when LIC_MEMFD=0
};

static bool parse_dlopen_flags(const std::vector<std::string>& flag_names, int& out_flags) {
    int flags = 0;
    bool has_binding_mode = false;
    for (const auto& f : flag_names) {
        if (f == "RTLD_NOW") {
            flags |= RTLD_NOW;
            has_binding_mode = true;
        } else if (f == "RTLD_LAZY") {
            flags |= RTLD_LAZY;
            has_binding_mode = true;
        } else if (f == "RTLD_GLOBAL") {
            flags |= RTLD_GLOBAL;
        } else if (f == "RTLD_LOCAL") {
            flags |= RTLD_LOCAL;
        } else if (f == "RTLD_DEEPBIND") {
#ifdef RTLD_DEEPBIND
            flags |= RTLD_DEEPBIND;
#endif
        } else if (f == "RTLD_NODELETE") {
            flags |= RTLD_NODELETE;
        } else if (f == "RTLD_NOLOAD") {
            flags |= RTLD_NOLOAD;
        } else {
            std::cerr << "[-] Unsupported load_flag in execution_template.json: " << f << "\n";
            return false;
        }
    }
    if (!has_binding_mode) {
        flags |= RTLD_NOW;
    }
    out_flags = flags;
    return true;
}

// Controlled dynamic-linker experiments. Defaults preserve the release template
// and the previous dependency flags. Changing scope/binding can break symbol
// visibility or move work from startup into VSL's first-use runtime path.
static int apply_dlopen_bench_overrides(int flags) {
    if (const char* binding = std::getenv("LIC_DLOPEN_BINDING")) {
        if (std::strcmp(binding, "lazy") == 0) {
            flags &= ~(RTLD_NOW | RTLD_LAZY);
            flags |= RTLD_LAZY;
        } else if (std::strcmp(binding, "now") == 0) {
            flags &= ~(RTLD_NOW | RTLD_LAZY);
            flags |= RTLD_NOW;
        } else {
            std::fprintf(stderr, "[BENCH] Ignoring invalid LIC_DLOPEN_BINDING='%s' (use now|lazy)\n", binding);
        }
    }
    if (const char* scope = std::getenv("LIC_DLOPEN_SCOPE")) {
        flags &= ~(RTLD_GLOBAL | RTLD_LOCAL);
        if (std::strcmp(scope, "local") == 0) flags |= RTLD_LOCAL;
        else if (std::strcmp(scope, "global") == 0) flags |= RTLD_GLOBAL;
        else {
            flags |= RTLD_GLOBAL;
            std::fprintf(stderr, "[BENCH] Ignoring invalid LIC_DLOPEN_SCOPE='%s' (use global|local)\n", scope);
        }
    }
    return flags;
}

// Create a sealed anonymous memfd in kernel RAM from a byte buffer
static int create_sealed_memfd(const std::string& label, const std::vector<uint8_t>& data) {
    LIC_PERF_SCOPE("create_sealed_memfd");
    int fd = memfd_create(label.c_str(), MFD_ALLOW_SEALING);
    if (fd < 0) return -1;

    size_t offset = 0;
    while (offset < data.size()) {
        ssize_t n = write(fd, data.data() + offset, data.size() - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            return -1;
        }
        offset += static_cast<size_t>(n);
    }
    lseek(fd, 0, SEEK_SET);
    if (lseek(fd, 0, SEEK_SET) < 0 ||
        fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

// Benchmark-only disk-backed artifact staging. Files are created with unique
// names and unlinked by the child immediately after dlopen(); the parent also
// performs best-effort cleanup when the worker exits.
static bool write_temp_payload_file(const std::string& label,
                                    const std::vector<uint8_t>& data,
                                    std::string& out_path) {
    std::string safe = label;
    for (char& c : safe) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (!(std::isalnum(u) || c == '_' || c == '-')) c = '_';
    }
    std::string pattern = "/tmp/lic_" + safe + "_XXXXXX";
    std::vector<char> tmpl(pattern.begin(), pattern.end());
    tmpl.push_back('\0');
    int fd = mkstemp(tmpl.data());
    if (fd < 0) return false;
    bool ok = true;
    size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = write(fd, data.data() + off, data.size() - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { ok = false; break; }
        off += static_cast<size_t>(n);
    }
    // Keep the temporary cleartext payload private to the loader account.
    if (ok && fchmod(fd, 0400) != 0) ok = false;
    if (close(fd) != 0) ok = false;
    if (!ok) {
        unlink(tmpl.data());
        return false;
    }
    out_path = tmpl.data();
    return true;
}

// =========================================================================
// Request release files (templates, shared libraries, configs) via MSG_DEP_REQ
// Verifies AES-GCM tag, SHA-256 content hash, and server master signature.
// Automatically retries files that fail hash or signature verification.
// =========================================================================
bool request_release_files(int sock,
                           EVP_PKEY* srv_master_pub,
                           const std::vector<std::string>& requested_paths,
                           std::map<std::string, std::vector<uint8_t>>& out_files) {
    LIC_PERF_SCOPE("request_release_files_total");
    out_files.clear();
    if (requested_paths.empty()) return true;

    std::vector<std::string> pending = requested_paths;

    for (int attempt = 1; attempt <= MAX_DEP_RETRIES && !pending.empty(); ++attempt) {
        uint8_t req = MSG_DEP_REQ;
        uint16_t net_count = htons(static_cast<uint16_t>(pending.size()));
        if (!send_all(sock, &req, 1) || !send_all(sock, &net_count, 2)) {
            std::cerr << "[-] Failed to send MSG_DEP_REQ.\n";
            return false;
        }

        for (const auto& name : pending) {
            uint16_t nlen = htons(static_cast<uint16_t>(name.size()));
            if (!send_all(sock, &nlen, 2) ||
                !send_all(sock, name.data(), name.size())) {
                std::cerr << "[-] Failed to send file path in MSG_DEP_REQ: " << name << "\n";
                return false;
            }
        }

        uint8_t resp = 0, status = 1;
        if (!recv_all(sock, &resp, 1) || !recv_all(sock, &status, 1) || resp != MSG_DEP_RESP) {
            std::cerr << "[-] Invalid MSG_DEP_RESP header.\n";
            return false;
        }

        if (status == 4) {
            std::cerr << "[SECURITY] Server rejected MSG_DEP_REQ (unauthorized session).\n";
            return false;
        }

        uint16_t net_out = 0;
        if (!recv_all(sock, &net_out, 2)) {
            std::cerr << "[-] Truncated MSG_DEP_RESP count.\n";
            return false;
        }
        uint16_t out_count = ntohs(net_out);

        if (status != 0 || out_count != pending.size()) {
            std::cerr << "[-] Server reported missing/unavailable release file(s) (status="
                      << static_cast<int>(status) << ").\n";
            return false;
        }

        std::vector<std::string> retry_list;

        for (uint16_t i = 0; i < out_count; ++i) {
            uint16_t nlen = 0;
            if (!recv_all(sock, &nlen, 2)) return false;
            nlen = ntohs(nlen);
            if (nlen == 0 || nlen > 256) return false;

            std::string name(nlen, '\0');
            uint8_t iv[12], tag[16];
            uint32_t elen = 0;

            if (!recv_all(sock, &name[0], nlen) ||
                !recv_all(sock, iv, 12) ||
                !recv_all(sock, tag, 16) ||
                !recv_all(sock, &elen, 4)) {
                return false;
            }

            elen = ntohl(elen);
            if (elen == 0 || elen > 64u * 1024u * 1024u) return false;

            std::vector<uint8_t> enc(elen);
            if (!recv_all(sock, enc.data(), elen)) return false;

            uint8_t lib_hash[32];
            uint16_t msig_len = 0;
            if (!recv_all(sock, lib_hash, 32) || !recv_all(sock, &msig_len, 2)) return false;
            msig_len = ntohs(msig_len);
            if (msig_len < 8 || msig_len > 1024) return false;

            std::vector<uint8_t> man_sig(msig_len);
            if (!recv_all(sock, man_sig.data(), msig_len)) return false;

            // With X25519 enabled, dependency payloads use the per-session AEAD key.
            // In the explicitly server-authorized no-key-exchange benchmark profile,
            // the signed file payload is transported in plaintext for measurement.
            std::vector<uint8_t> plain;
            if (session_key_ready) {
                if (!aead_decrypt(SESSION_AEAD_KEY, iv, tag, enc, plain)) {
                    std::cerr << "[!] AES-GCM decrypt/tag failed for '" << name
                              << "' (attempt " << attempt << "/" << MAX_DEP_RETRIES << ") — scheduling retry.\n";
                    retry_list.push_back(name);
                    continue;
                }
            } else {
                plain = std::move(enc);
            }

            // 2. Compute SHA-256(name || plain) and verify against server-claimed hash
            uint8_t calc_hash[32];
            {
                EVP_MD_CTX* md = EVP_MD_CTX_new();
                EVP_DigestInit_ex(md, EVP_sha256(), nullptr);
                EVP_DigestUpdate(md, name.data(), name.size());
                EVP_DigestUpdate(md, plain.data(), plain.size());
                EVP_DigestFinal_ex(md, calc_hash, nullptr);
                EVP_MD_CTX_free(md);
            }
            if (CRYPTO_memcmp(calc_hash, lib_hash, 32) != 0) {
                std::cerr << "[!] Content SHA-256 mismatch for '" << name
                          << "' (attempt " << attempt << "/" << MAX_DEP_RETRIES << ") — scheduling retry.\n";
                OPENSSL_cleanse(plain.data(), plain.size());
                retry_list.push_back(name);
                continue;
            }

            // 3. Verify server master signature over lib_hash
            std::vector<uint8_t> man_msg(lib_hash, lib_hash + 32);
            if (!verify_server_signature(srv_master_pub, man_msg, man_sig)) {
                std::cerr << "[!] Server master signature verification failed for '" << name
                          << "' (attempt " << attempt << "/" << MAX_DEP_RETRIES << ") — scheduling retry.\n";
                OPENSSL_cleanse(plain.data(), plain.size());
                retry_list.push_back(name);
                continue;
            }

            out_files[name] = std::move(plain);
        }

        pending = std::move(retry_list);
    }

    if (!pending.empty()) {
        std::cerr << "[SECURITY ALERT] Failed to verify integrity/signature of release files after "
                  << MAX_DEP_RETRIES << " attempts:\n";
        for (const auto& p : pending) {
            std::cerr << "    - " << p << "\n";
        }
        return false;
    }

    return true;
}

// =========================================================================
// CPU affinity (ported from client_loader_s — critical for PPS stability)
// Default: product keeps the full allowed mask. Opt-in with LIC_PIN_LOADER.
// When opted in, NIC IRQs / RPS / XPS are steered off the loader CPU.
// =========================================================================
// Opt in: LIC_PIN_LOADER=last  (highest allowed CPU) or LIC_PIN_LOADER=<cpu>.
// When that is set, NIC IRQs are moved onto the product mask. Stop irqbalance
// or it will put the IRQ back within seconds.
struct AffinityPlan {
    cpu_set_t loader_mask{};
    cpu_set_t product_mask{};
    bool split = false;
    int loader_cpu = -1;
};

static AffinityPlan make_affinity_plan() {
    AffinityPlan plan;
    cpu_set_t allowed;
    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) {
        std::fprintf(stderr, "[!] sched_getaffinity failed: %s\n", strerror(errno));
        return plan;
    }

    const char* setting = std::getenv("LIC_PIN_LOADER");
    if (!setting || setting[0] == '\0' || setting[0] == '0') {
        std::fprintf(stderr,
                     "[*] Product keeps the full allowed CPU mask "
                     "(heartbeat is not pinned). Set LIC_PIN_LOADER=last to opt in.\n");
        return plan;
    }

    std::vector<int> cpus;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (CPU_ISSET(cpu, &allowed)) cpus.push_back(cpu);
    }
    if (cpus.size() < 2) {
        std::fprintf(stderr, "[*] CPU affinity split skipped: fewer than 2 allowed CPUs\n");
        return plan;
    }

    int selected = cpus.back();
    if (std::strcmp(setting, "last") != 0 && std::strcmp(setting, "auto") != 0) {
        char* end = nullptr;
        errno = 0;
        long requested = std::strtol(setting, &end, 10);
        if (errno == 0 && end && *end == '\0' && requested >= 0 && requested < CPU_SETSIZE &&
            CPU_ISSET(static_cast<int>(requested), &allowed)) {
            selected = static_cast<int>(requested);
        } else {
            std::fprintf(stderr, "[!] Invalid/unavailable LIC_PIN_LOADER='%s'; using CPU %d\n",
                         setting, selected);
        }
    }

    plan.loader_cpu = selected;
    CPU_ZERO(&plan.loader_mask);
    CPU_SET(selected, &plan.loader_mask);
    plan.product_mask = allowed;
    CPU_CLR(selected, &plan.product_mask);
    plan.split = true;
    return plan;
}

static std::string affinity_list(const cpu_set_t& mask) {
    std::ostringstream oss;
    bool first = true;
    int run_start = -1, prev = -1;
    auto emit = [&](int a, int b) {
        if (!first) oss << ',';
        first = false;
        if (a == b) oss << a;
        else oss << a << '-' << b;
    };
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (!CPU_ISSET(cpu, &mask)) continue;
        if (run_start < 0) run_start = prev = cpu;
        else if (cpu == prev + 1) prev = cpu;
        else {
            emit(run_start, prev);
            run_start = prev = cpu;
        }
    }
    if (run_start >= 0) emit(run_start, prev);
    return oss.str();
}

static bool write_text_file(const std::string& path, const std::string& text) {
    int fd = open(path.c_str(), O_WRONLY | O_TRUNC);
    if (fd < 0) return false;
    std::string data = text;
    if (data.empty() || data.back() != '\n') data.push_back('\n');
    const ssize_t n = write(fd, data.data(), data.size());
    close(fd);
    return n == static_cast<ssize_t>(data.size());
}

static bool irq_line_is_nic(const std::string& line) {
    size_t end = line.size();
    while (end > 0 && (line[end - 1] == ' ' || line[end - 1] == '\t')) --end;
    size_t start = end;
    while (start > 0 && line[start - 1] != ' ' && line[start - 1] != '\t') --start;
    if (start >= end) return false;
    const std::string name = line.substr(start, end - start);
    static const char* keys[] = {
        "eth", "ens", "enp", "eno", "mlx", "i40e", "ice-", "ixgbe", "igb",
        "bnxt", "virtio", "vmxnet", "ena", "gve", "hv_netvsc", "e1000", "tg3",
        "bnx2x", nullptr
    };
    for (int i = 0; keys[i]; ++i) {
        if (name.find(keys[i]) != std::string::npos) return true;
    }
    return false;
}

// Clear one CPU in an existing rps/xps mask. Never enable a mask that was off:
// turning RPS on changes the packet path and can itself cost PPS.
static bool clear_cpu_in_mask_file(const std::string& path, int clear_cpu) {
    std::ifstream in(path);
    if (!in) return false;
    std::string content;
    std::getline(in, content);
    std::string hex;
    for (char c : content) {
        if (c == ',' || c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
        hex.push_back(c);
    }
    if (hex.empty()) return false;
    bool any = false;
    for (char c : hex) {
        if (c != '0') { any = true; break; }
    }
    if (!any) return false;

    const int nibble_from_right = clear_cpu / 4;
    const int bit_in_nibble = clear_cpu % 4;
    if (nibble_from_right >= static_cast<int>(hex.size())) return false;
    const int idx = static_cast<int>(hex.size()) - 1 - nibble_from_right;
    auto nibble = [](char ch) -> int {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
        if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
        return -1;
    };
    int val = nibble(hex[idx]);
    if (val < 0) return false;
    if ((val & (1 << bit_in_nibble)) == 0) return false;
    val &= ~(1 << bit_in_nibble);
    static const char* digits = "0123456789abcdef";
    hex[idx] = digits[val];

    std::string grouped;
    int count = 0;
    for (int i = static_cast<int>(hex.size()) - 1; i >= 0; --i) {
        if (count == 8) {
            grouped.push_back(',');
            count = 0;
        }
        grouped.push_back(hex[i]);
        ++count;
    }
    std::reverse(grouped.begin(), grouped.end());
    return write_text_file(path, grouped);
}

static void steer_nic_off_loader_cpu(int loader_cpu, const cpu_set_t& product_mask) {
    const std::string list = affinity_list(product_mask);
    if (list.empty()) return;

    if (access("/run/irqbalance.pid", F_OK) == 0 ||
        access("/var/run/irqbalance.pid", F_OK) == 0) {
        std::fprintf(stderr,
                     "[!] irqbalance is running. It will move NIC IRQs back onto CPU %d "
                     "and the PPS swing will return. Stop irqbalance for this test.\n",
                     loader_cpu);
    }

    int moved = 0, failed = 0;
    std::ifstream irqs("/proc/interrupts");
    std::string line;
    while (std::getline(irqs, line)) {
        if (!irq_line_is_nic(line)) continue;
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string num;
        for (size_t i = 0; i < colon; ++i) {
            if (line[i] >= '0' && line[i] <= '9') num.push_back(line[i]);
        }
        if (num.empty()) continue;
        const std::string path = "/proc/irq/" + num + "/smp_affinity_list";
        if (write_text_file(path, list)) ++moved;
        else ++failed;
    }

    int queues = 0;
    DIR* nd = opendir("/sys/class/net");
    if (nd) {
        while (dirent* e = readdir(nd)) {
            if (e->d_name[0] == '.' || std::strcmp(e->d_name, "lo") == 0) continue;
            const std::string base = std::string("/sys/class/net/") + e->d_name + "/queues";
            DIR* qd = opendir(base.c_str());
            if (!qd) continue;
            while (dirent* q = readdir(qd)) {
                if (q->d_name[0] == '.') continue;
                const bool rx = std::strncmp(q->d_name, "rx-", 3) == 0;
                const bool tx = std::strncmp(q->d_name, "tx-", 3) == 0;
                if (!rx && !tx) continue;
                const char* leaf = rx ? "/rps_cpus" : "/xps_cpus";
                if (clear_cpu_in_mask_file(base + "/" + q->d_name + leaf, loader_cpu))
                    ++queues;
            }
            closedir(qd);
        }
        closedir(nd);
    }

    std::fprintf(stderr,
                 "[*] NIC IRQ affinity -> %s (moved=%d failed=%d, rps/xps queues updated=%d). "
                 "Loader CPU %d no longer receives product packets.\n",
                 list.c_str(), moved, failed, queues, loader_cpu);
}

static void apply_loader_affinity(const AffinityPlan& plan) {
    if (!plan.split) return;
    if (sched_setaffinity(0, sizeof(plan.loader_mask), &plan.loader_mask) != 0)
        std::fprintf(stderr, "[!] loader sched_setaffinity(cpu=%d): %s\n",
                     plan.loader_cpu, strerror(errno));
    else
        std::fprintf(stderr, "[*] Loader pinned to CPU %d; product excludes this CPU\n",
                     plan.loader_cpu);
}

static void apply_product_affinity(const AffinityPlan& plan) {
    if (!plan.split) return;
    if (sched_setaffinity(0, sizeof(plan.product_mask), &plan.product_mask) != 0)
        std::fprintf(stderr, "[!] product sched_setaffinity(excluding CPU %d) failed: %s\n",
                     plan.loader_cpu, strerror(errno));
    else
        std::fprintf(stderr, "[*] Product CPU mask: %s\n",
                     affinity_list(plan.product_mask).c_str());
}



// Legacy simple half-split kept as fallback when LIC_CPU_PIN=1 (old e behaviour).
// Prefer LIC_PIN_LOADER=last instead.
static void pin_process_cpu_half(bool child_side) {
    if (!env_flag("LIC_CPU_PIN", false))
        return;
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n < 2) return;
    cpu_set_t set;
    CPU_ZERO(&set);
    long half = n / 2;
    if (half < 1) half = 1;
    if (child_side) {
        for (long i = half; i < n; ++i) CPU_SET((int)i, &set);
    } else {
        for (long i = 0; i < half; ++i) CPU_SET((int)i, &set);
    }
    if (sched_setaffinity(0, sizeof(set), &set) != 0)
        std::fprintf(stderr, "[!] sched_setaffinity: %s\n", strerror(errno));
    else
        std::fprintf(stderr, "[*] CPU affinity: %s half (total_cpus=%ld) [LIC_CPU_PIN=1]\n",
                     child_side ? "product" : "loader", n);
}

// Mount sealed memfd configuration files into a private mount namespace (zero disk write).
// Falls back to temporary file with strict cleanup if CLONE_NEWNS is unavailable (e.g., non-root).
static bool stage_configs_in_child(const std::vector<MemfdCfgEntry>& cfgs,
                                   std::vector<std::string>& fallback_disk_paths,
                                   bool require_private_namespace = false) {
    LIC_PERF_SCOPE("stage_configs_in_child");
    if (cfgs.empty()) return true;

    auto copy_source_to_fd = [](const MemfdCfgEntry& cfg, int out_fd) -> bool {
        int in_fd = cfg.mem_fd;
        bool close_in = false;
        if (in_fd < 0 && !cfg.disk_path.empty()) {
            in_fd = open(cfg.disk_path.c_str(), O_RDONLY | O_CLOEXEC);
            close_in = true;
        }
        if (in_fd < 0) return false;
        if (lseek(in_fd, 0, SEEK_SET) < 0) {
            if (close_in) close(in_fd);
            return false;
        }
        char buf[16384];
        bool ok = true;
        for (;;) {
            const ssize_t n = read(in_fd, buf, sizeof(buf));
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) { ok = false; break; }
            if (n == 0) break;
            ssize_t off = 0;
            while (off < n) {
                const ssize_t w = write(out_fd, buf + off, static_cast<size_t>(n - off));
                if (w < 0 && errno == EINTR) continue;
                if (w <= 0) { ok = false; break; }
                off += w;
            }
            if (!ok) break;
        }
        if (close_in) close(in_fd);
        return ok;
    };

    bool have_priv_ns = false;
    if (unshare(CLONE_NEWNS) == 0 &&
        mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) == 0) {
        have_priv_ns = true;
    }

    if (have_priv_ns) {
        std::set<std::string> mounted_dirs;
        for (const auto& cfg : cfgs) {
            fs::path target(cfg.install_path);
            fs::path parent = target.parent_path();
            if (parent.empty()) {
                std::fprintf(stderr, "[-] Invalid config install_path: %s\n", cfg.install_path.c_str());
                return false;
            }
            const std::string parent_str = parent.string();
            if (!mounted_dirs.count(parent_str)) {
                std::error_code ec;
                fs::create_directories(parent, ec);
                if (ec || mount("tmpfs", parent_str.c_str(), "tmpfs",
                                MS_NOSUID | MS_NODEV, "size=8m,mode=0755") != 0) {
                    std::fprintf(stderr, "[-] Failed to mount private tmpfs on %s: %s\n",
                                 parent_str.c_str(), ec ? ec.message().c_str() : strerror(errno));
                    return false;
                }
                mounted_dirs.insert(parent_str);
            }
            int out_fd = open(cfg.install_path.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
            if (out_fd < 0) {
                std::fprintf(stderr, "[-] Cannot create config %s: %s\n",
                             cfg.install_path.c_str(), strerror(errno));
                return false;
            }
            const bool copied = copy_source_to_fd(cfg, out_fd);
            const int saved_errno = errno;
            close(out_fd);
            if (!copied) {
                std::fprintf(stderr, "[-] Copy to config %s failed: %s\n",
                             cfg.install_path.c_str(), strerror(saved_errno));
                return false;
            }
            chmod(cfg.install_path.c_str(), 0444);
            if (cfg.mem_fd >= 0) close(cfg.mem_fd);
            if (!cfg.disk_path.empty()) unlink(cfg.disk_path.c_str());
        }
        return true;
    }

    // Native execv() replaces the worker and prevents child-side cleanup after
    // VSL exits. Refuse this fallback in native-runner mode to avoid leaving
    // installed config files behind on the host filesystem.
    if (require_private_namespace) {
        std::fprintf(stderr, "[-] Native runner mode requires a private mount namespace for configuration staging.\n");
        return false;
    }

    // Fallback: config files are written to their requested paths and removed
    // after the SO entry point returns. This path is not RAM-only.
    std::fprintf(stderr, "[!] Private mount namespace unavailable; staging configs at their install paths with cleanup.\n");
    for (const auto& cfg : cfgs) {
        fs::path target(cfg.install_path);
        std::error_code ec;
        if (!target.parent_path().empty()) fs::create_directories(target.parent_path(), ec);
        if (ec) {
            std::fprintf(stderr, "[-] Cannot create config directory for %s: %s\n",
                         cfg.install_path.c_str(), ec.message().c_str());
            return false;
        }
        int out_fd = open(cfg.install_path.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
        if (out_fd < 0) {
            std::fprintf(stderr, "[-] Cannot write config %s: %s\n",
                         cfg.install_path.c_str(), strerror(errno));
            return false;
        }
        const bool copied = copy_source_to_fd(cfg, out_fd);
        const int saved_errno = errno;
        close(out_fd);
        if (!copied) {
            std::fprintf(stderr, "[-] Failed writing config %s: %s\n",
                         cfg.install_path.c_str(), strerror(saved_errno));
            return false;
        }
        if (cfg.mem_fd >= 0) close(cfg.mem_fd);
        if (!cfg.disk_path.empty()) unlink(cfg.disk_path.c_str());
        fallback_disk_paths.push_back(cfg.install_path);
    }
    return true;
}

int main(int argc, char* argv[]) {
    g_perf_enabled = env_flag("LIC_PERF", false);
    LIC_PERF_SCOPE("loader_process_lifetime");
    PerfScope perf_loader_prepare("loader_prepare_until_fork");

    if (argc < 5) {
        std::cerr << "Usage: " << argv[0]
                  << " <SERVER_IP> <PRODUCT_NAME> <PRODUCT_VARIANT> <PRODUCT_VERSION> [PORT]\n";
        std::cerr << "  Example: " << argv[0]
                  << " 172.30.104.240 vsl vsl-c 1.0.0\n";
        std::cerr << "  Set LIC_ACTIVATION_CODE in the environment.\n";
        std::cerr << "  PORT default 4444, or env LIC_SERVER_PORT.\n";
        return 1;
    }

    const char* server_ip = argv[1];
    const bool key_exchange_enabled = env_flag("LIC_KEY_EXCHANGE", true);
    const bool auth_enabled = env_flag("LIC_AUTH", true);
    const bool rsa_identity_enabled = env_flag("LIC_RSA_IDENTITY", true);
    const bool is_so = env_flag("LIC_IS_SO", true);
    const bool memfd_enabled = env_flag("LIC_MEMFD", true);
    const bool deps_on_client = env_flag("LIC_DEPS_ON_CLIENT", false);
    const char* runner_env = std::getenv("LIC_RUNNER_PATH");
    const std::string runner_path = (runner_env && *runner_env) ? runner_env : "./build/vsl_runner";

    const char* activation_env = std::getenv("LIC_ACTIVATION_CODE");
    std::string activation_code = activation_env ? activation_env : "";
    if (auth_enabled && activation_code.empty()) {
        std::cerr << "[-] LIC_ACTIVATION_CODE is required when LIC_AUTH=1.\n";
        return 1;
    }
    if (activation_code.size() > 128) {
        std::cerr << "[-] LIC_ACTIVATION_CODE exceeds the 128-byte protocol limit.\n";
        return 1;
    }
    if (auth_enabled && !rsa_identity_enabled) {
        std::cerr << "[-] LIC_AUTH=1 requires LIC_RSA_IDENTITY=1.\n";
        return 2;
    }
    if (!auth_enabled && !env_flag("LIC_SKIP_HB", false)) {
        std::cerr << "[-] LIC_AUTH=0 requires LIC_SKIP_HB=1 (no authenticated ratchet identity exists).\n";
        return 2;
    }
    if (!is_so && !deps_on_client) {
        std::cerr << "[-] LIC_IS_SO=0 requires LIC_DEPS_ON_CLIENT=1; vsl_runner must use installed dependencies.\n";
        return 2;
    }
    if (!is_so) {
        std::cerr << "[BENCH] Native vsl_runner is always executed from its local disk path; "
                     "LIC_MEMFD controls only how release configuration files are staged.\n";
    }
    std::string product_name    = argv[2];
    std::string product_variant = argv[3];
    std::string product_version = argv[4];

    uint16_t server_port = 4444;
    if (const char* ep = std::getenv("LIC_SERVER_PORT")) {
        int p = atoi(ep);
        if (p > 0 && p < 65536) server_port = static_cast<uint16_t>(p);
    }
    if (argc >= 6) {
        char* endp = nullptr;
        long p = strtol(argv[5], &endp, 10);
        if (endp && *endp == '\0' && p > 0 && p < 65536)
            server_port = static_cast<uint16_t>(p);
    }

    if (const char* hb = std::getenv("LIC_HB_MS")) {
        int v = atoi(hb);
        if (v >= 1000 && v <= 120000) HB_INTERVAL_MS = v;
    }
    const bool skip_hb = env_flag("LIC_SKIP_HB", false);
    const bool watchdog_enabled = env_flag("LIC_WATCHDOG", true);

    if (skip_hb) {
        std::cerr << "[BENCH WARNING] LIC_SKIP_HB=1 disables server ratchet heartbeats; "
                     "use only in an isolated performance test.\n";
    }
    if (!watchdog_enabled) {
        std::cerr << "[BENCH WARNING] LIC_WATCHDOG=0 disables independent watchdog supervision.\n";
    }
    if (skip_hb && !watchdog_enabled) {
        std::cerr << "[-] Refusing LIC_SKIP_HB=1 together with LIC_WATCHDOG=0: "
                     "both server heartbeat and watchdog supervision would be disabled.\n";
        return 2;
    }

    // New mode is opt-in. The legacy Loader-owned heartbeat remains the default.
    const bool product_hb_requested = env_flag("LIC_HB_PRODUCT", false);
    const bool use_product_hb = product_hb_requested && !skip_hb;

    std::cerr << "[BENCH] LIC_KEY_EXCHANGE=" << key_exchange_enabled
              << " LIC_AUTH=" << auth_enabled
              << " LIC_RSA_IDENTITY=" << rsa_identity_enabled
              << " LIC_IS_SO=" << is_so
              << " LIC_MEMFD=" << memfd_enabled
              << " LIC_DEPS_ON_CLIENT=" << deps_on_client << "\n";
    if (!key_exchange_enabled || !auth_enabled || !is_so || !memfd_enabled || deps_on_client)
        std::cerr << "[BENCH WARNING] Non-default licensing/runtime profile requested; use only on an isolated lab server.\n";

    std::cerr << "[BENCH] LIC_PERF=" << (g_perf_enabled ? 1 : 0)
              << " LIC_CPU_PIN=" << (env_flag("LIC_CPU_PIN", false) ? 1 : 0)
              << " LIC_MLOCKALL=" << (env_flag("LIC_MLOCKALL", false) ? 1 : 0)
              << " LIC_WATCHDOG=" << (watchdog_enabled ? 1 : 0)
              << " heartbeat=" << (skip_hb ? "off" : (use_product_hb ? "product-managed" : "loader-managed"))
              << "\n";

    if (prctl(PR_SET_DUMPABLE, 0) != 0)
        std::cerr << "[!] prctl(PR_SET_DUMPABLE) failed: " << strerror(errno) << "\n";

    // Generate the client RSA identity only when requested. With LIC_AUTH=0,
    // LIC_RSA_IDENTITY=1 measures key-generation cost without using the key.
    lic::EphemeralIdentity client_id;
    if (rsa_identity_enabled) {
        PerfScope perf_identity_init("ephemeral_identity_initialization");
        client_id.ensure_fresh();
        perf_identity_init.stop();
        std::cout << "[+] Ephemeral RSA identity initialized (used=" << (auth_enabled ? 1 : 0) << ")\n";
    } else {
        std::cout << "[BENCH] Client RSA identity generation disabled.\n";
    }

    // Load server master public key for verifying server signatures & release manifests
    EVP_PKEY* srv_master_pub = nullptr;
    {
        FILE* pub_f = fopen("server_master_pub.pem", "r");
        if (!pub_f) {
            std::cerr << "[-] Missing server_master_pub.pem!\n";
            return 1;
        }
        srv_master_pub = PEM_read_PUBKEY(pub_f, nullptr, nullptr, nullptr);
        fclose(pub_f);
    }
    if (!srv_master_pub) {
        std::cerr << "[-] Failed to parse server_master_pub.pem\n";
        return 1;
    }

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        perror("[-] socket()");
        EVP_PKEY_free(srv_master_pub);
        return 1;
    }
    sockaddr_in srv{};
    srv.sin_family = AF_INET;
    srv.sin_port = htons(server_port);
    if (inet_pton(AF_INET, server_ip, &srv.sin_addr) != 1) {
        std::cerr << "[-] Invalid server IP: " << server_ip << "\n";
        close(sock);
        EVP_PKEY_free(srv_master_pub);
        return 1;
    }

    std::cout << "[*] Connecting to " << server_ip << ":" << server_port << " ...\n";
    PerfScope perf_tcp_connect("tcp_connect");
    if (connect(sock, (sockaddr*)&srv, sizeof(srv)) < 0) {
        std::cerr << "[-] Connection to License Server failed ("
                  << server_ip << ":" << server_port << "): " << strerror(errno) << "\n";
        close(sock);
        EVP_PKEY_free(srv_master_pub);
        return 1;
    }
    perf_tcp_connect.stop();
    std::cout << "[+] Connected to License Server\n";

    timeval tv{30, 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    // =========================================================================
    // Stage -1: Negotiate benchmark profile with the server.
    // The server rejects non-default profiles unless started with
    // --allow-benchmark-modes and bound to a private/lab address.
    // =========================================================================
    {
        uint8_t flags = 0;
        if (key_exchange_enabled) flags |= BENCH_F_KEY_EXCHANGE;
        if (auth_enabled) flags |= BENCH_F_AUTH;
        if (is_so) flags |= BENCH_F_IS_SO;
        if (memfd_enabled) flags |= BENCH_F_MEMFD;
        if (deps_on_client) flags |= BENCH_F_DEPS_LOCAL;
        const uint8_t req = MSG_BENCH_MODE_REQ;
        const uint8_t version = 1;
        uint8_t resp = 0, status = 1;
        if (!send_all(sock, &req, 1) || !send_all(sock, &version, 1) ||
            !send_all(sock, &flags, 1) || !recv_all(sock, &resp, 1) ||
            !recv_all(sock, &status, 1) || resp != MSG_BENCH_MODE_RESP || status != 0) {
            std::cerr << "[-] Server rejected benchmark profile (status=" << static_cast<int>(status)
                      << "). Check server --allow-benchmark-modes and client/server versions.\n";
            close(sock);
            EVP_PKEY_free(srv_master_pub);
            return 1;
        }
    }

    // =========================================================================
    // Stage 0: X25519 ECDH Key Exchange -> Per-Session AEAD Key
    // =========================================================================
    if (key_exchange_enabled) {
        LIC_PERF_SCOPE("x25519_session_key_exchange");
        uint8_t client_eph_pub[32] = {};
        EVP_PKEY* client_eph_priv = nullptr;
        if (!x25519_keygen(client_eph_pub, &client_eph_priv)) {
            std::cerr << "[-] X25519 keygen failed\n";
            close(sock);
            EVP_PKEY_free(srv_master_pub);
            return 1;
        }
        uint8_t ke_req = MSG_KEY_EXCH_REQ;
        send_all(sock, &ke_req, 1);
        send_all(sock, client_eph_pub, 32);

        uint8_t ke_resp = 0, ke_st = 1;
        uint8_t server_eph_pub[32] = {};
        if (!recv_all(sock, &ke_resp, 1) || !recv_all(sock, &ke_st, 1) ||
            ke_resp != MSG_KEY_EXCH_RESP || ke_st != 0 ||
            !recv_all(sock, server_eph_pub, 32)) {
            std::cerr << "[-] Key exchange failed\n";
            EVP_PKEY_free(client_eph_priv);
            close(sock);
            EVP_PKEY_free(srv_master_pub);
            return 1;
        }
        uint8_t info[16] = {};
        if (!x25519_derive(client_eph_priv, server_eph_pub, info, sizeof(info), SESSION_AEAD_KEY)) {
            std::cerr << "[-] ECDH derive failed\n";
            EVP_PKEY_free(client_eph_priv);
            close(sock);
            EVP_PKEY_free(srv_master_pub);
            return 1;
        }
        EVP_PKEY_free(client_eph_priv);
        session_key_ready = true;
        std::cout << "[*] Session AEAD key established via X25519 ECDH\n";
    } else {
        std::cerr << "[BENCH WARNING] X25519 key exchange disabled; portions of the test protocol use plaintext.\n";
    }

    // =========================================================================
    // Stage 1: Product / Variant / Version Selection (MSG_PROD_SLCT_REQ / RESP)
    // Wire format: type, u16 product_len, product, u16 variant_len, variant,
    //              u16 version_len, version. Lengths use network byte order.
    // =========================================================================
    {
        if (product_name.empty() || product_name.size() > 64 ||
            product_variant.empty() || product_variant.size() > 64 ||
            product_version.empty() || product_version.size() > 32) {
            std::cerr << "[-] Invalid product, variant or version length.\n";
            close(sock);
            EVP_PKEY_free(srv_master_pub);
            return 1;
        }

        uint8_t sel_req = MSG_PROD_SLCT_REQ;
        uint16_t net_name_len = htons(static_cast<uint16_t>(product_name.size()));
        uint16_t net_variant_len = htons(static_cast<uint16_t>(product_variant.size()));
        uint16_t net_ver_len = htons(static_cast<uint16_t>(product_version.size()));

        if (!send_all(sock, &sel_req, 1) ||
            !send_all(sock, &net_name_len, 2) ||
            !send_all(sock, product_name.data(), product_name.size()) ||
            !send_all(sock, &net_variant_len, 2) ||
            !send_all(sock, product_variant.data(), product_variant.size()) ||
            !send_all(sock, &net_ver_len, 2) ||
            !send_all(sock, product_version.data(), product_version.size())) {
            std::cerr << "[-] Failed to send product/variant selection request.\n";
            close(sock);
            EVP_PKEY_free(srv_master_pub);
            return 1;
        }

        uint8_t sel_resp = 0, sel_status = 1;
        if (!recv_all(sock, &sel_resp, 1) || !recv_all(sock, &sel_status, 1) ||
            sel_resp != MSG_PROD_SLCT_RESP || sel_status != 0) {
            std::cerr << "[ACCESS DENIED] Product/variant selection rejected by server (status="
                      << static_cast<int>(sel_status) << "): requested '"
                      << product_name << "/" << product_variant << " "
                      << product_version << "'\n";
            close(sock);
            EVP_PKEY_free(srv_master_pub);
            return 1;
        }
        std::cout << "[+] Product selected on server: " << product_name << "/"
                  << product_variant << " " << product_version << "\n";
    }

    // Shared grant transcript fields. They remain zero in no-auth benchmark mode.
    uint8_t session_id[16] = {};
    uint8_t server_challenge[32] = {};
    uint8_t local_dynamic_hash[32] = {};
    uint8_t auth_pub_fp[32] = {};
    uint8_t next_ratchet_chal[32] = {};
    uint64_t net_seq = 0;

    if (auth_enabled) {
        // =====================================================================
        // Stage 2: Request Server Challenge & Session ID
        // =====================================================================
        uint8_t chal_req = MSG_CHALLENGE_REQ;
        if (!send_all(sock, &chal_req, 1)) {
            std::cerr << "[-] Failed to request server challenge.\n";
            close(sock); EVP_PKEY_free(srv_master_pub); return 1;
        }
        uint8_t chal_resp = 0, chal_status = 1;
        if (!recv_all(sock, &chal_resp, 1) || !recv_all(sock, &chal_status, 1) ||
            chal_resp != MSG_CHALLENGE_RESP || chal_status != 0 ||
            !recv_all(sock, session_id, 16) || !recv_all(sock, server_challenge, 32)) {
            std::cerr << "[-] Failed to obtain Server Challenge.\n";
            close(sock); EVP_PKEY_free(srv_master_pub); return 1;
        }

        // =====================================================================
        // Stage 3: Fingerprint Construction, Signing & Authentication Request
        // =====================================================================
        PerfScope perf_auth_material("fingerprint_and_auth_signing");
        client_id.ensure_fresh();
        lic::FingerprintBundle fp = lic::build_fingerprint(activation_code);
        std::memcpy(local_dynamic_hash, fp.hash, 32);

        std::string static_plain;
        {
            auto rd_str = [](const std::vector<uint8_t>& b, size_t& o) -> std::string {
                if (o + 4 > b.size()) return {};
                uint32_t n = (uint32_t(b[o]) << 24) | (uint32_t(b[o + 1]) << 16) |
                             (uint32_t(b[o + 2]) << 8) | uint32_t(b[o + 3]);
                o += 4;
                if (o + n > b.size()) return {};
                std::string value(reinterpret_cast<const char*>(&b[o]), n);
                o += n;
                return value;
            };
            size_t o = 0;
            std::string act = rd_str(fp.fixed_blob, o);
            std::string mid = rd_str(fp.fixed_blob, o);
            std::string uuid = rd_str(fp.fixed_blob, o);
            std::string board = rd_str(fp.fixed_blob, o);
            (void)act;
            static_plain =
                "MB_SERIAL=" + (board.empty() ? std::string("unknown") : board) + "\n"
                "BIOS_UUID=" + (uuid.empty() ? std::string("unknown") : uuid) + "\n"
                "VM_GEN_ID=sw-ephemeral\n"
                "CPUID=sw-ephemeral\n"
                "PCI_TOPO=sw-ephemeral\n"
                "MAC_ADDR=sw-ephemeral\n"
                "MACHINE_ID=" + (mid.empty() ? std::string("unknown") : mid) + "\n";
        }
        std::vector<uint8_t> combined_fp_payload(static_plain.begin(), static_plain.end());
        combined_fp_payload.insert(combined_fp_payload.end(), local_dynamic_hash, local_dynamic_hash + 32);

        uint8_t fp_iv[12] = {}, fp_tag[16] = {};
        std::vector<uint8_t> enc_fp_packet;
        if (session_key_ready) {
            if (!aead_encrypt(SESSION_AEAD_KEY, combined_fp_payload, fp_iv, fp_tag, enc_fp_packet)) {
                std::cerr << "[-] AES-GCM encrypt of fingerprint failed.\n";
                close(sock); EVP_PKEY_free(srv_master_pub); return 1;
            }
        } else {
            // Benchmark-only: RSA signature still authenticates the fingerprint,
            // but its transport confidentiality is absent without X25519.
            enc_fp_packet = combined_fp_payload;
        }

        std::vector<uint8_t> data_to_sign;
        data_to_sign.insert(data_to_sign.end(), session_id, session_id + 16);
        data_to_sign.insert(data_to_sign.end(), server_challenge, server_challenge + 32);
        data_to_sign.insert(data_to_sign.end(), combined_fp_payload.begin(), combined_fp_payload.end());

        std::vector<uint8_t> token_sig;
        if (!client_id.sign_sha256(data_to_sign, token_sig)) {
            std::cerr << "[-] Ephemeral identity signing failed!\n";
            close(sock); EVP_PKEY_free(srv_master_pub); return 1;
        }
        std::vector<uint8_t> token_pub_der = client_id.public_der();
        SHA256(token_pub_der.data(), token_pub_der.size(), auth_pub_fp);
        perf_auth_material.stop();
        if (token_pub_der.empty()) {
            std::cerr << "[-] Empty ephemeral public key\n";
            close(sock); EVP_PKEY_free(srv_master_pub); return 1;
        }

        const uint8_t auth_req = MSG_AUTH_EXEC_REQ;
        const uint16_t net_code_len = htons(static_cast<uint16_t>(activation_code.size()));
        const uint32_t net_enc_fp_len = htonl(static_cast<uint32_t>(enc_fp_packet.size()));
        const uint16_t net_pub_len = htons(static_cast<uint16_t>(token_pub_der.size()));
        const uint16_t net_sig_len = htons(static_cast<uint16_t>(token_sig.size()));
        const uint8_t client_eph_pub[32] = {};
        if (!send_all(sock, &auth_req, 1) ||
            !send_all(sock, &net_code_len, 2) ||
            !send_all(sock, activation_code.data(), activation_code.size()) ||
            !send_all(sock, session_id, 16) ||
            !send_all(sock, server_challenge, 32) ||
            !send_all(sock, fp_iv, 12) || !send_all(sock, fp_tag, 16) ||
            !send_all(sock, &net_enc_fp_len, 4) ||
            !send_all(sock, enc_fp_packet.data(), enc_fp_packet.size()) ||
            !send_all(sock, &net_pub_len, 2) ||
            !send_all(sock, token_pub_der.data(), token_pub_der.size()) ||
            !send_all(sock, &net_sig_len, 2) ||
            !send_all(sock, token_sig.data(), token_sig.size()) ||
            !send_all(sock, client_eph_pub, sizeof(client_eph_pub))) {
            std::cerr << "[-] Failed to send authentication request.\n";
            close(sock); EVP_PKEY_free(srv_master_pub); return 1;
        }
    } else {
        // Server permits this request only when its explicit benchmark-mode gate is enabled.
        const uint8_t req = MSG_BENCH_EXEC_REQ;
        if (!send_all(sock, &req, 1)) {
            std::cerr << "[-] Failed to request unauthenticated benchmark grant.\n";
            close(sock); EVP_PKEY_free(srv_master_pub); return 1;
        }
        std::cerr << "[BENCH WARNING] Client authentication and RSA proof-of-possession are disabled.\n";
    }

    // =========================================================================
    // Stage 4: Receive & Verify Authenticated Main Product Library
    // =========================================================================
    uint8_t resp_type = 0, status = 1;
    if (!recv_all(sock, &resp_type, 1) || !recv_all(sock, &status, 1) ||
        resp_type != MSG_AUTH_EXEC_RESP || status != 0) {
        std::cerr << "\n[ACCESS DENIED BY SERVER] Error Code: " << (int)status << "\n";
        if (status == 1)  std::cerr << "[REASON] Unauthorized IP Address.\n";
        if (status == 2)  std::cerr << "[REASON] Invalid Activation Code.\n";
        if (status == 3)  std::cerr << "[REASON] Concurrent Session Limit Reached.\n";
        if (status == 4)  std::cerr << "[REASON] License Revoked.\n";
        if (status == 5)  std::cerr << "[REASON] Client Signature Rejected.\n";
        if (status == 8)  std::cerr << "[REASON] Replay Attack / Expired Challenge Detected.\n";
        if (status == 10) std::cerr << "[REASON] Max Enrolled Clients Reached.\n";
        if (status == 11) std::cerr << "[REASON] Latency Policy Triggered (Server-side).\n";
        if (status == 12) std::cerr << "[REASON] Product Not Selected.\n";
        close(sock);
        EVP_PKEY_free(srv_master_pub);
        return 1;
    }

    uint8_t server_returned_dyn_hash[32] = {};
    uint8_t key_wrap_iv[12], key_wrap_tag[16];
    std::vector<uint8_t> wrapped_aes_key;
    uint8_t aes_iv[12], aes_tag[16];
    uint16_t net_srv_sig_len = 0;
    uint32_t net_bin_len = 0;
    uint32_t net_wrap_len = 0;
    uint8_t server_eph_pub[32] = {};

    if (!recv_all(sock, server_returned_dyn_hash, 32) ||
        !recv_all(sock, &net_seq, 8) ||
        !recv_all(sock, next_ratchet_chal, 32) ||
        !recv_all(sock, server_eph_pub, 32) ||
        !recv_all(sock, key_wrap_iv, 12) ||
        !recv_all(sock, key_wrap_tag, 16) ||
        !recv_all(sock, &net_wrap_len, 4)) {
        std::cerr << "[-] Truncated server AUTH response (header).\n";
        close(sock);
        EVP_PKEY_free(srv_master_pub);
        return 1;
    }
    net_wrap_len = ntohl(net_wrap_len);
    if ((is_so && (net_wrap_len == 0 || net_wrap_len > 512)) ||
        (!is_so && net_wrap_len != 0)) {
        std::cerr << "[-] Invalid wrapped key length for selected execution mode.\n";
        close(sock);
        EVP_PKEY_free(srv_master_pub);
        return 1;
    }
    wrapped_aes_key.resize(net_wrap_len);
    if (!recv_all(sock, wrapped_aes_key.data(), net_wrap_len) ||
        !recv_all(sock, aes_iv, 12) ||
        !recv_all(sock, aes_tag, 16) ||
        !recv_all(sock, &net_srv_sig_len, 2)) {
        std::cerr << "[-] Truncated server AUTH response (key wrap).\n";
        close(sock);
        EVP_PKEY_free(srv_master_pub);
        return 1;
    }
    uint8_t key_digest[32];
    SHA256(SESSION_AEAD_KEY, 32, key_digest);
    std::cerr
        << "[DIAG] Wrapped key length: "
        << wrapped_aes_key.size()
        << " | Session key ID: "
        << bytes_to_hex(key_digest, 8)
        << "\n";

    uint16_t srv_sig_len = ntohs(net_srv_sig_len);
    if (srv_sig_len < 8 || srv_sig_len > 1024) {
        std::cerr << "[-] Invalid server signature length.\n";
        close(sock);
        EVP_PKEY_free(srv_master_pub);
        return 1;
    }
    std::vector<uint8_t> srv_sig(srv_sig_len);
    if (!recv_all(sock, srv_sig.data(), srv_sig.size()) ||
        !recv_all(sock, &net_bin_len, 4)) {
        std::cerr << "[-] Truncated server AUTH response (signature).\n";
        close(sock);
        EVP_PKEY_free(srv_master_pub);
        return 1;
    }
    uint32_t bin_len = ntohl(net_bin_len);
    if ((is_so && (bin_len == 0 || bin_len > 64u * 1024u * 1024u)) ||
        (!is_so && bin_len != 0)) {
        std::cerr << "[-] Invalid product payload length for selected execution mode.\n";
        close(sock);
        EVP_PKEY_free(srv_master_pub);
        return 1;
    }
    std::vector<uint8_t> enc_product(bin_len);
    PerfScope perf_receive_product("receive_encrypted_product");
    if (!recv_all(sock, enc_product.data(), enc_product.size())) {
        std::cerr << "[-] Truncated server AUTH response (product).\n";
        close(sock);
        EVP_PKEY_free(srv_master_pub);
        return 1;
    }
    perf_receive_product.stop();

    uint8_t package_hash[32] = {};
    PerfScope perf_package_hash("main_package_hash");
    {
        EVP_MD_CTX* pctx = EVP_MD_CTX_new();
        if (pctx &&
            EVP_DigestInit_ex(pctx, EVP_sha256(), nullptr) == 1 &&
            EVP_DigestUpdate(pctx, wrapped_aes_key.data(), wrapped_aes_key.size()) == 1 &&
            EVP_DigestUpdate(pctx, aes_iv, 12) == 1 &&
            EVP_DigestUpdate(pctx, enc_product.data(), enc_product.size()) == 1 &&
            EVP_DigestUpdate(pctx, aes_tag, 16) == 1) {
            unsigned int plen = 0;
            EVP_DigestFinal_ex(pctx, package_hash, &plen);
        }
        if (pctx) EVP_MD_CTX_free(pctx);
    }
    perf_package_hash.stop();

    PerfScope perf_main_package_signature("build_and_verify_main_package_signature");
    std::vector<uint8_t> verify_blob;
    verify_blob.insert(verify_blob.end(), session_id, session_id + 16);
    verify_blob.insert(verify_blob.end(), server_challenge, server_challenge + 32);
    verify_blob.insert(verify_blob.end(), server_returned_dyn_hash, server_returned_dyn_hash + 32);
    verify_blob.insert(verify_blob.end(), package_hash, package_hash + 32);
    verify_blob.insert(verify_blob.end(), (uint8_t*)&net_seq, (uint8_t*)&net_seq + 8);
    verify_blob.insert(verify_blob.end(), next_ratchet_chal, next_ratchet_chal + 32);
    verify_blob.insert(verify_blob.end(), server_eph_pub, server_eph_pub + 32);
    verify_blob.insert(verify_blob.end(), key_wrap_iv, key_wrap_iv + 12);
    verify_blob.insert(verify_blob.end(), key_wrap_tag, key_wrap_tag + 16);
    uint32_t be_wrap = htonl(static_cast<uint32_t>(wrapped_aes_key.size()));
    verify_blob.insert(verify_blob.end(), (uint8_t*)&be_wrap, (uint8_t*)&be_wrap + 4);
    verify_blob.insert(verify_blob.end(), wrapped_aes_key.begin(), wrapped_aes_key.end());
    verify_blob.insert(verify_blob.end(), aes_iv, aes_iv + 12);
    verify_blob.insert(verify_blob.end(), aes_tag, aes_tag + 16);
    verify_blob.insert(verify_blob.end(), enc_product.begin(), enc_product.end());

    if (!verify_server_signature(srv_master_pub, verify_blob, srv_sig)) {
        std::cerr << "[SECURITY ALERT] Server Digital Signature Verification FAILED!\n";
        close(sock);
        EVP_PKEY_free(srv_master_pub);
        return 1;
    }
    perf_main_package_signature.stop();

    if (auth_enabled && CRYPTO_memcmp(server_returned_dyn_hash, local_dynamic_hash, 32) != 0) {
        std::cerr << "[SECURITY ALERT] Dynamic Fingerprint Hash MISMATCH!\n";
        close(sock);
        EVP_PKEY_free(srv_master_pub);
        return 1;
    }

    std::cout << (auth_enabled
        ? "[+] Server Signature Verified & Dynamic Data Hash Matched in RAM!\n"
        : "[+] Server package signature verified (client authentication bypass profile).\n");
    // Unwrap AES key and decrypt main product library in RAM when SO mode is selected.
    std::vector<uint8_t> plain_product;
    if (is_so) {
        std::vector<uint8_t> product_aes_key;
        bool unwrapped = false;
        if (auth_enabled && rsa_identity_enabled && wrapped_aes_key.size() >= 128) {
            std::vector<uint8_t> now_pub = client_id.public_der();
            uint8_t now_fp[32] = {};
            SHA256(now_pub.data(), now_pub.size(), now_fp);
            std::cerr << "[DIAG] AUTH pubkey fp: " << bytes_to_hex(auth_pub_fp, 8)
                      << " | current pubkey fp: " << bytes_to_hex(now_fp, 8) << "\n";
            std::vector<uint8_t> pt;
            if (client_id.decrypt_oaep(wrapped_aes_key, pt) && pt.size() == 32) {
                product_aes_key = std::move(pt);
                unwrapped = true;
                std::cout << "[+] Product AES key unwrapped via ephemeral RSA identity\n";
            }
        }
        if (!unwrapped && session_key_ready) {
            if (!aead_decrypt(SESSION_AEAD_KEY, key_wrap_iv, key_wrap_tag,
                              wrapped_aes_key, product_aes_key) || product_aes_key.size() != 32) {
                std::cerr << "[CRYPTO FAILURE] Failed to unwrap product AES key via session AEAD.\n";
                close(sock); EVP_PKEY_free(srv_master_pub); return 1;
            }
            unwrapped = true;
            std::cout << "[+] Product AES key unwrapped via session AEAD\n";
        }
        if (!unwrapped && !session_key_ready && !auth_enabled && wrapped_aes_key.size() == 32) {
            // Deliberately exposed key in the server-authorized no-auth/no-ECDH benchmark profile.
            product_aes_key = wrapped_aes_key;
            unwrapped = true;
            std::cerr << "[BENCH WARNING] Product AES key was transported in plaintext.\n";
        }
        if (!unwrapped) {
            std::cerr << "[CRYPTO FAILURE] No compatible product-key unwrap mode.\n";
            close(sock); EVP_PKEY_free(srv_master_pub); return 1;
        }

        PerfScope perf_main_product_decrypt("main_product_aes_gcm_decryption");
        EVP_CIPHER_CTX* gcm_ctx = EVP_CIPHER_CTX_new();
        if (!gcm_ctx) {
            OPENSSL_cleanse(product_aes_key.data(), product_aes_key.size());
            close(sock); EVP_PKEY_free(srv_master_pub); return 1;
        }
        plain_product.resize(enc_product.size());
        int l1 = 0, l2 = 0;
        bool dec_ok = EVP_DecryptInit_ex(gcm_ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(gcm_ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
            EVP_DecryptInit_ex(gcm_ctx, nullptr, nullptr, product_aes_key.data(), aes_iv) == 1 &&
            EVP_DecryptUpdate(gcm_ctx, plain_product.data(), &l1, enc_product.data(), static_cast<int>(enc_product.size())) == 1 &&
            EVP_CIPHER_CTX_ctrl(gcm_ctx, EVP_CTRL_GCM_SET_TAG, 16, aes_tag) == 1 &&
            EVP_DecryptFinal_ex(gcm_ctx, plain_product.data() + l1, &l2) > 0;
        EVP_CIPHER_CTX_free(gcm_ctx);
        if (!dec_ok) {
            std::cerr << "[CRYPTO FAILURE] Product Binary GCM Integrity Check Failed!\n";
            OPENSSL_cleanse(product_aes_key.data(), product_aes_key.size());
            close(sock); EVP_PKEY_free(srv_master_pub); return 1;
        }
        plain_product.resize(static_cast<size_t>(l1 + l2));
        perf_main_product_decrypt.stop();
        OPENSSL_cleanse(product_aes_key.data(), product_aes_key.size());
    } else {
        std::cout << "[BENCH] Server did not send an SO payload; local vsl_runner will be execv()'d.\n";
    }
    OPENSSL_cleanse(enc_product.data(), enc_product.size());
    enc_product.clear();
    enc_product.shrink_to_fit();

    // =========================================================================
    // Stage 5: Fetch & Parse Templates in RAM (Zero-Disk)
    // =========================================================================
    std::vector<ServerFileSpec> server_file_specs;
    ExecutionSpec exec_spec;

    {
        LIC_PERF_SCOPE("fetch_and_parse_release_templates");
        std::map<std::string, std::vector<uint8_t>> tpl_files;
        if (!request_release_files(sock, srv_master_pub,
                                   {"dependency_template.json", "execution_template.json"},
                                   tpl_files)) {
            std::cerr << "[-] Failed to retrieve release templates from server.\n";
            OPENSSL_cleanse(plain_product.data(), plain_product.size());
            close(sock);
            EVP_PKEY_free(srv_master_pub);
            return 1;
        }

        try {
            auto& dep_raw  = tpl_files.at("dependency_template.json");
            auto& exec_raw = tpl_files.at("execution_template.json");

            json dep_json  = json::parse(std::string(dep_raw.begin(), dep_raw.end()));
            json exec_json = json::parse(std::string(exec_raw.begin(), exec_raw.end()));

            // Immediately cleanse raw template bytes from RAM after parsing
            OPENSSL_cleanse(dep_raw.data(), dep_raw.size());
            OPENSSL_cleanse(exec_raw.data(), exec_raw.size());
            tpl_files.clear();

            if (dep_json.at("schema_version").get<int>() != 1 ||
                exec_json.at("schema_version").get<int>() != 1) {
                throw std::runtime_error("Unsupported template schema_version");
            }

            if (dep_json.at("product").get<std::string>() != product_name ||
                dep_json.at("variant").get<std::string>() != product_variant ||
                dep_json.at("version").get<std::string>() != product_version ||
                exec_json.at("product").get<std::string>() != product_name ||
                exec_json.at("variant").get<std::string>() != product_variant ||
                exec_json.at("version").get<std::string>() != product_version) {
                throw std::runtime_error(
                    "Template product/variant/version does not match requested release");
            }

            // 1. Validate local client_prerequisites
            if (dep_json.contains("client_prerequisites")) {
                for (const auto& prereq : dep_json.at("client_prerequisites")) {
                    std::string lib_name = prereq.get<std::string>();
                    if (!lib_available_on_system(lib_name)) {
                        std::cerr << "[-] Missing client prerequisite library on host: "
                                  << lib_name << "\n";
                        OPENSSL_cleanse(plain_product.data(), plain_product.size());
                        close(sock);
                        EVP_PKEY_free(srv_master_pub);
                        return 1;
                    }
                    std::cout << "[PREREQ] Verified on host: " << lib_name << "\n";
                }
            }

            // 2. Parse execution_template.json runtime specification
            const auto& rt = exec_json.at("runtime");
            exec_spec.library      = rt.at("library").get<std::string>();
            exec_spec.entry_symbol = rt.at("entry_symbol").get<std::string>();

            if (rt.contains("arguments")) {
                for (const auto& a : rt.at("arguments")) {
                    exec_spec.arguments.push_back(a.get<std::string>());
                }
            }
            if (exec_spec.arguments.empty()) {
                exec_spec.arguments.push_back(product_name);
            }

            std::vector<std::string> flag_names;
            if (rt.contains("load_flags")) {
                for (const auto& fl : rt.at("load_flags")) {
                    flag_names.push_back(fl.get<std::string>());
                }
            }
            if (!parse_dlopen_flags(flag_names, exec_spec.dlopen_flags)) {
                OPENSSL_cleanse(plain_product.data(), plain_product.size());
                close(sock);
                EVP_PKEY_free(srv_master_pub);
                return 1;
            }

            // 3. Parse server_files from dependency_template.json
            bool main_listed = false;
            for (const auto& item : dep_json.at("server_files")) {
                ServerFileSpec spec;
                spec.id   = item.at("id").get<int>();
                spec.path = item.at("path").get<std::string>();
                spec.type = item.at("type").get<std::string>();
                if (item.contains("install_path")) {
                    spec.install_path = item.at("install_path").get<std::string>();
                }
                if (spec.path == exec_spec.library) {
                    main_listed = true;
                }
                server_file_specs.push_back(std::move(spec));
            }

            if (!main_listed) {
                throw std::runtime_error("runtime.library is not listed in dependency_template.json");
            }

            std::cout << "[+] Release templates validated in RAM (Zero-Disk).\n";
        } catch (const std::exception& e) {
            std::cerr << "[-] Template validation failed: " << e.what() << "\n";
            OPENSSL_cleanse(plain_product.data(), plain_product.size());
            close(sock);
            EVP_PKEY_free(srv_master_pub);
            return 1;
        }
    }

    // =========================================================================
    // Stage 6: Request All Dependencies & Configs from Server -> Stage into memfd
    // =========================================================================
    std::vector<std::string> files_to_fetch;
    for (const auto& spec : server_file_specs) {
        // Main SO is carried in AUTH response only in SO mode.
        if (is_so && spec.path == exec_spec.library) continue;
        // In client-dependency mode, shared libraries must already be installed;
        // configuration files are still retrieved from the release package.
        if (deps_on_client && spec.type == "shared_library") continue;
        files_to_fetch.push_back(spec.path);
    }

    std::map<std::string, std::vector<uint8_t>> fetched_files;
    PerfScope perf_dependency_transfer("fetch_release_dependencies");
    if (!request_release_files(sock, srv_master_pub, files_to_fetch, fetched_files)) {
        std::cerr << "[-] Failed to obtain release dependencies/configs from server.\n";
        OPENSSL_cleanse(plain_product.data(), plain_product.size());
        close(sock);
        EVP_PKEY_free(srv_master_pub);
        return 1;
    }

    perf_dependency_transfer.stop();

    // SO mode can stage the decrypted library either in a sealed memfd or in
    // a short-lived disk file. Native runner mode does not stage a main payload.
    PerfScope perf_memfd_staging("stage_all_release_files_into_memfd_or_disk");
    int main_mem_fd = -1;
    std::string main_disk_path;
    if (is_so) {
        if (memfd_enabled) {
            main_mem_fd = create_sealed_memfd("protected_runtime_payload", plain_product);
            if (main_mem_fd < 0) {
                std::cerr << "[-] Failed to create main product memfd.\n";
                close(sock); EVP_PKEY_free(srv_master_pub); return 1;
            }
        } else if (!write_temp_payload_file("vsl_main", plain_product, main_disk_path)) {
            std::cerr << "[-] Failed to create temporary disk-backed VSL library.\n";
            close(sock); EVP_PKEY_free(srv_master_pub); return 1;
        }
    }
    OPENSSL_cleanse(plain_product.data(), plain_product.size());
    plain_product.clear();
    plain_product.shrink_to_fit();

    // Create sealed memfds or temporary disk files for server-delivered SO dependencies.
    std::vector<MemfdLibEntry> memfd_libs;
    std::vector<MemfdCfgEntry> memfd_cfgs;

    auto cleanup_all_memfds = [&]() {
        if (main_mem_fd >= 0) { close(main_mem_fd); main_mem_fd = -1; }
        if (!main_disk_path.empty()) { unlink(main_disk_path.c_str()); main_disk_path.clear(); }
        for (auto& l : memfd_libs) {
            if (l.mem_fd >= 0) { close(l.mem_fd); l.mem_fd = -1; }
            if (!l.disk_path.empty()) { unlink(l.disk_path.c_str()); l.disk_path.clear(); }
        }
        for (auto& c : memfd_cfgs) {
            if (c.mem_fd >= 0) { close(c.mem_fd); c.mem_fd = -1; }
            if (!c.disk_path.empty()) { unlink(c.disk_path.c_str()); c.disk_path.clear(); }
        }
    };
    auto close_parent_memfd_handles = [&]() {
        if (main_mem_fd >= 0) { close(main_mem_fd); main_mem_fd = -1; }
        for (auto& l : memfd_libs) {
            if (l.mem_fd >= 0) { close(l.mem_fd); l.mem_fd = -1; }
        }
        for (auto& c : memfd_cfgs) {
            if (c.mem_fd >= 0) { close(c.mem_fd); c.mem_fd = -1; }
        }
    };

    for (const auto& spec : server_file_specs) {
        if (is_so && spec.path == exec_spec.library) continue;
        if (deps_on_client && spec.type == "shared_library") continue;

        auto it = fetched_files.find(spec.path);
        if (it == fetched_files.end()) {
            std::cerr << "[-] Missing fetched file in response map: " << spec.path << "\n";
            cleanup_all_memfds();
            close(sock);
            EVP_PKEY_free(srv_master_pub);
            return 1;
        }

        auto& raw_bytes = it->second;
        if (spec.type == "shared_library") {
            std::string soname = basename_str(spec.path);
            if (memfd_enabled) {
                int fd = create_sealed_memfd(soname, raw_bytes);
                OPENSSL_cleanse(raw_bytes.data(), raw_bytes.size());
                if (fd < 0) {
                    std::cerr << "[-] Failed to create memfd for shared library: " << spec.path << "\n";
                    cleanup_all_memfds(); close(sock); EVP_PKEY_free(srv_master_pub); return 1;
                }
                memfd_libs.push_back({spec.path, soname, fd, {}});
                std::cout << "[DEP] Shared library '" << soname << "' staged in sealed memfd (RAM)\n";
            } else {
                std::string disk_path;
                if (!write_temp_payload_file(soname, raw_bytes, disk_path)) {
                    OPENSSL_cleanse(raw_bytes.data(), raw_bytes.size());
                    std::cerr << "[-] Failed to stage disk-backed dependency: " << spec.path << "\n";
                    cleanup_all_memfds(); close(sock); EVP_PKEY_free(srv_master_pub); return 1;
                }
                OPENSSL_cleanse(raw_bytes.data(), raw_bytes.size());
                memfd_libs.push_back({spec.path, soname, -1, disk_path});
                std::cout << "[DEP] Shared library '" << soname << "' staged in temporary disk file\n";
            }
        } else if (spec.type == "configuration") {
            if (spec.install_path.empty()) {
                std::cerr << "[-] Configuration file missing install_path: " << spec.path << "\n";
                OPENSSL_cleanse(raw_bytes.data(), raw_bytes.size());
                cleanup_all_memfds();
                close(sock);
                EVP_PKEY_free(srv_master_pub);
                return 1;
            }
            if (memfd_enabled) {
                int fd = create_sealed_memfd("cfg_" + basename_str(spec.install_path), raw_bytes);
                OPENSSL_cleanse(raw_bytes.data(), raw_bytes.size());
                if (fd < 0) {
                    std::cerr << "[-] Failed to create memfd for config: " << spec.path << "\n";
                    cleanup_all_memfds();
                    close(sock);
                    EVP_PKEY_free(srv_master_pub);
                    return 1;
                }
                memfd_cfgs.push_back({spec.path, spec.install_path, fd, {}});
                std::cout << "[CFG] Config '" << spec.path << "' staged through memfd\n";
            } else {
                std::string disk_path;
                if (!write_temp_payload_file("cfg_" + basename_str(spec.install_path), raw_bytes, disk_path)) {
                    OPENSSL_cleanse(raw_bytes.data(), raw_bytes.size());
                    std::cerr << "[-] Failed to stage disk-backed config: " << spec.path << "\n";
                    cleanup_all_memfds();
                    close(sock);
                    EVP_PKEY_free(srv_master_pub);
                    return 1;
                }
                OPENSSL_cleanse(raw_bytes.data(), raw_bytes.size());
                memfd_cfgs.push_back({spec.path, spec.install_path, -1, disk_path});
                std::cout << "[CFG] Config '" << spec.path << "' staged through temporary disk file\n";
            }
        } else {
            std::cerr << "[-] Unsupported file type in dependency_template.json: " << spec.type << "\n";
            OPENSSL_cleanse(raw_bytes.data(), raw_bytes.size());
            cleanup_all_memfds();
            close(sock);
            EVP_PKEY_free(srv_master_pub);
            return 1;
        }
    }
    fetched_files.clear();
    perf_memfd_staging.stop();

    // =========================================================================
    // Stage 7: Fork Worker Process & Execute Product
    // =========================================================================
    if (!is_so && access(runner_path.c_str(), X_OK) != 0) {
        std::cerr << "[-] Local vsl_runner is not executable: " << runner_path
                  << " (set LIC_RUNNER_PATH).\n";
        cleanup_all_memfds(); close(sock); EVP_PKEY_free(srv_master_pub); return 1;
    }
    static pid_t g_worker_pid = -1;
    auto kill_worker = [](int) {
        if (g_worker_pid > 0) {
            kill(-g_worker_pid, SIGKILL);
            waitpid(g_worker_pid, nullptr, 0);
        }
        _exit(1);
    };
    signal(SIGTERM, kill_worker);
    signal(SIGINT, kill_worker);
    signal(SIGHUP, kill_worker);

    // Parent owns TCP + EphemeralIdentity; Child/VSL owns only the IPC client endpoint.
    int hb_ipc_fds[2] = {-1, -1};
    if (use_product_hb && socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, hb_ipc_fds) != 0) {
        std::cerr << "[-] socketpair() for product Heartbeat IPC failed: "
                  << strerror(errno) << "\n";
        cleanup_all_memfds();
        close(sock);
        EVP_PKEY_free(srv_master_pub);
        return 1;
    }

    perf_loader_prepare.stop();

    // Affinity plan (from s): default keeps full mask for product.
    // Opt-in with LIC_PIN_LOADER=last|<cpu>. Legacy LIC_CPU_PIN=1 still works.
    const AffinityPlan affinity_plan = make_affinity_plan();

    PerfScope perf_fork("fork_worker_process");
    pid_t worker_pid = fork();
    if (worker_pid == 0) perf_fork.cancel();
    else perf_fork.stop();
    if (worker_pid == 0) {
        setpgid(0, 0);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() == 1) _exit(1);
        // Prefer new affinity plan; fall back to old half-pin if LIC_CPU_PIN=1
        if (affinity_plan.split)
            apply_product_affinity(affinity_plan);
        else
            pin_process_cpu_half(true);
        prctl(PR_SET_DUMPABLE, 0);
        if (use_product_hb) {
            close(hb_ipc_fds[0]); // Child must never hold the Parent endpoint.
            char hb_fd_text[32];
            std::snprintf(hb_fd_text, sizeof(hb_fd_text), "%d", hb_ipc_fds[1]);
            if (setenv("LIC_HB_IPC_FD", hb_fd_text, 1) != 0) {
                std::fprintf(stderr, "[-] Failed to export Heartbeat IPC FD.\n");
                _exit(127);
            }
        }

        // The Parent retains its COW copy and uses it to sign server Heartbeats.
        // The product Child must not retain a usable copy of that private key.
        client_id.discard_private_key();
        OPENSSL_cleanse(SESSION_AEAD_KEY, sizeof(SESSION_AEAD_KEY));
        session_key_ready = false;
        close(sock);

        // 1. Mount RAM-backed configuration files into private mount namespace
        std::vector<std::string> fallback_disk_cfgs;
        if (!stage_configs_in_child(memfd_cfgs, fallback_disk_cfgs, !is_so)) {
            std::fprintf(stderr, "[-] Failed to stage configuration files in worker.\n");
            _exit(127);
        }

        // Native executable mode: execute the installed vsl_runner directly.
        // Its DT_NEEDED libraries are resolved by the normal ELF loader.
        if (!is_so) {
    std::fprintf(stderr,
                 "[BENCH] ENTERED native runner branch (is_so=0)\n");

    // Find the config using its package-relative path.
    auto cfg_it = std::find_if(
        memfd_cfgs.begin(), memfd_cfgs.end(),
        [](const MemfdCfgEntry& cfg) {
            return cfg.relative_path == "configs/vsl.json";
        });

    if (cfg_it == memfd_cfgs.end()) {
        std::fprintf(stderr,
                     "[-] Native runner config not found.\n");
        _exit(127);
    }

    const std::string config_path = cfg_it->install_path;

    if (config_path.empty() || access(config_path.c_str(), R_OK) != 0) {
        std::fprintf(stderr,
                     "[-] Native config inaccessible: %s (%s)\n",
                     config_path.c_str(), strerror(errno));
        _exit(127);
    }

    // Configure the library search path for the new process.
    const char* lib_dir = std::getenv("LIC_CLIENT_LIB_DIR");

    if (lib_dir && *lib_dir) {
        const char* old_ld = std::getenv("LD_LIBRARY_PATH");
        std::string new_ld = lib_dir;

        if (old_ld && *old_ld)
            new_ld += std::string(":") + old_ld;

        if (setenv("LD_LIBRARY_PATH", new_ld.c_str(), 1) != 0) {
            std::fprintf(stderr, "[-] setenv failed: %s\n",
                         strerror(errno));
            _exit(127);
        }
    }

    // Use vsl_runner's actual command-line interface.
    std::vector<std::string> args = {
        runner_path,
        "--config_path",
        config_path
    };

    std::vector<char*> argv;
    for (auto& arg : args)
        argv.push_back(arg.data());

    argv.push_back(nullptr);

    std::fprintf(stderr,
                 "[BENCH] execv native VSL runner: %s\n"
                 "[BENCH] config: %s\n",
                 runner_path.c_str(), config_path.c_str());

    execv(runner_path.c_str(), argv.data());

    // Reached only if execv fails.
    std::fprintf(stderr, "[-] execv failed: %s\n",
                 strerror(errno));

    _exit(127);
}

        // 2. Load release dependencies. They either come from local disk
        // (LIC_DEPS_ON_CLIENT=1) or from memfd / short-lived temporary files.
        PerfScope perf_dependency_dlopen("all_dependency_dlopen_preload");
        if (deps_on_client) {
            const char* local_dir_env = std::getenv("LIC_CLIENT_LIB_DIR");
            const std::string local_dir = (local_dir_env && *local_dir_env) ? local_dir_env : "";
            for (const auto& spec : server_file_specs) {
                if (spec.type != "shared_library" || spec.path == exec_spec.library) continue;
                const std::string soname = basename_str(spec.path);
                const std::string load_path = local_dir.empty() ? soname : (local_dir + "/" + soname);
                dlerror();
                PerfScope perf_dep_dlopen("client_installed_dependency_dlopen");
                void* h = dlopen(load_path.c_str(), apply_dlopen_bench_overrides(RTLD_NOW | RTLD_GLOBAL));
                if (!h) {
                    const char* err = dlerror();
                    std::fprintf(stderr, "[-] Local dependency '%s' unavailable: %s\n",
                                 load_path.c_str(), err ? err : "unknown");
                    _exit(127);
                }
                std::fprintf(stderr, "[DEP] Loaded client-installed dependency %s\n", load_path.c_str());
            }
        } else {
            for (size_t i = 0; i < memfd_libs.size(); ++i) {
                std::string load_path;
                char fd_path[64];
                if (memfd_enabled) {
                    std::snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", memfd_libs[i].mem_fd);
                    load_path = fd_path;
                } else {
                    load_path = memfd_libs[i].disk_path;
                }
                dlerror();
                PerfScope perf_dep_dlopen("dependency_dlopen_attempt");
                void* h = dlopen(load_path.c_str(), apply_dlopen_bench_overrides(RTLD_NOW | RTLD_GLOBAL));
                if (!h) {
                    const char* err = dlerror();
                    std::fprintf(stderr, "[-] dlopen dependency %s failed: %s\n",
                                 memfd_libs[i].soname.c_str(), err ? err : "unknown");
                    _exit(127);
                }
                if (memfd_libs[i].mem_fd >= 0) {
                    close(memfd_libs[i].mem_fd);
                    memfd_libs[i].mem_fd = -1;
                }
                if (!memfd_libs[i].disk_path.empty()) unlink(memfd_libs[i].disk_path.c_str());
                std::fprintf(stderr, "[DEP] Loaded %s\n", memfd_libs[i].soname.c_str());
            }
        }
        perf_dependency_dlopen.stop();

        // 3. Load main product SO from memfd or temporary disk file.
        char main_fd_path[64];
        std::string main_load_path;
        if (memfd_enabled) {
            std::snprintf(main_fd_path, sizeof(main_fd_path), "/proc/self/fd/%d", main_mem_fd);
            main_load_path = main_fd_path;
        } else {
            main_load_path = main_disk_path;
        }
        dlerror();
        PerfScope perf_main_dlopen("main_product_dlopen");
        const int effective_main_dlopen_flags = apply_dlopen_bench_overrides(exec_spec.dlopen_flags);
        std::fprintf(stderr, "[BENCH] main dlopen flags=0x%x path=%s\n",
                     effective_main_dlopen_flags, main_load_path.c_str());
        void* prod = dlopen(main_load_path.c_str(), effective_main_dlopen_flags);
        if (main_mem_fd >= 0) { close(main_mem_fd); main_mem_fd = -1; }
        if (!main_disk_path.empty()) unlink(main_disk_path.c_str());
        if (!prod) {
            const char* err = dlerror();
            std::fprintf(stderr, "[-] dlopen(main product) failed: %s\n", err ? err : "unknown");
            for (const auto& p : fallback_disk_cfgs) unlink(p.c_str());
            _exit(127);
        }
        perf_main_dlopen.stop();

        // 4. Resolve entry_symbol from execution_template.json
        using entry_fn_t = int (*)(int, const char**);
        dlerror();
        PerfScope perf_entry_lookup("product_entry_symbol_lookup");
        auto entry = reinterpret_cast<entry_fn_t>(dlsym(prod, exec_spec.entry_symbol.c_str()));
        const char* sym_err = dlerror();
        if (sym_err || !entry) {
            std::fprintf(stderr, "[-] dlsym(%s) failed: %s\n",
                         exec_spec.entry_symbol.c_str(), sym_err ? sym_err : "null");
            for (const auto& p : fallback_disk_cfgs) unlink(p.c_str());
            _exit(127);
        }
        perf_entry_lookup.stop();

        // 5. Build argv from execution_template.json and invoke entry_symbol
        std::vector<const char*> app_argv;
        app_argv.reserve(exec_spec.arguments.size() + 1);
        for (const auto& arg : exec_spec.arguments) {
            app_argv.push_back(arg.c_str());
        }
        app_argv.push_back(nullptr);

        // Apply memory locking in the product child: Linux does not inherit
        // mlockall() locks across fork(). This is a diagnostic knob; it can
        // fail because of RLIMIT_MEMLOCK or affect future allocations.
        if (env_flag("LIC_MLOCKALL", false)) {
            if (mlockall(MCL_CURRENT | MCL_FUTURE) != 0)
                std::fprintf(stderr, "[BENCH] product-child mlockall failed: %s\n", strerror(errno));
            else
                std::fprintf(stderr, "[BENCH] product-child memory locking enabled\n");
        }

        std::fprintf(stderr, "[+] Calling %s() (argc=%zu)\n",
                     exec_spec.entry_symbol.c_str(), exec_spec.arguments.size());
        // Return decrypt / staging arena memory before the measured product window
        // (ported from s — reduces allocator noise in the first seconds of runtime).
        malloc_trim(0);
        int rc = entry(static_cast<int>(exec_spec.arguments.size()), app_argv.data());

        for (const auto& p : fallback_disk_cfgs) unlink(p.c_str());
        _exit(rc == 0 ? 0 : rc);
    }

    if (worker_pid < 0) {
        std::cerr << "[-] fork failed.\n";
        if (hb_ipc_fds[0] >= 0) close(hb_ipc_fds[0]);
        if (hb_ipc_fds[1] >= 0) close(hb_ipc_fds[1]);
        cleanup_all_memfds();
        close(sock);
        EVP_PKEY_free(srv_master_pub);
        return 1;
    }

    if (use_product_hb) {
        close(hb_ipc_fds[1]); // Parent must never hold the Child endpoint.
        hb_ipc_fds[1] = -1;
    }

    // Parent closes its copies of memfds; child holds mapped segments in RAM
    setpgid(worker_pid, worker_pid);
    g_worker_pid = worker_pid;
    close_parent_memfd_handles();
    if (affinity_plan.split) {
        apply_loader_affinity(affinity_plan);
        steer_nic_off_loader_cpu(affinity_plan.loader_cpu, affinity_plan.product_mask);
    } else {
        pin_process_cpu_half(false);
    }

    // Lower loader priority so heartbeat does not compete with product
    // when CPUs are not split (ported from s).
    if (setpriority(PRIO_PROCESS, 0, 10) != 0)
        std::fprintf(stderr, "[!] setpriority(loader heartbeat): %s\n", strerror(errno));

    std::unique_ptr<ProductWatchdog> watchdog;
    if (watchdog_enabled) {
        watchdog.reset(new ProductWatchdog(/*timeout_ms=*/8000));
        watchdog->set_product_pgid(worker_pid);
        watchdog->pulse();
        watchdog->start();
        std::cout << "[+] Independent watchdog started (8s timeout).\n";
    } else {
        std::cout << "[BENCH] Independent watchdog disabled by LIC_WATCHDOG=0.\n";
    }

    std::cout << "[+] Loader child created (PID=" << worker_pid
              << ", PGID=" << worker_pid
              << ", Zero-Disk memfd, " << memfd_libs.size() << " lib(s), "
              << memfd_cfgs.size() << " config(s)); product load is not yet confirmed.\n";

    // =========================================================================
    // Stage 8: Runtime Ratchet Heartbeat Loop
    // =========================================================================
    if (skip_hb) {
        std::cout << "[!] LIC_SKIP_HB=1 — heartbeat disabled (diagnosis mode)\n";
        while (true) {
            if (watchdog) watchdog->pulse();
            int st = 0;
            pid_t r = waitpid(worker_pid, &st, WNOHANG);
            if (r > 0) {
                report_worker_exit(st);
                std::cout << "[*] Closing license session.\n";
                break;
            }
            if (r < 0 && errno != EINTR) break;
            usleep(500 * 1000);
        }
        goto hb_done;
    }

    else if (use_product_hb) {
        // VSL's dedicated Heartbeat thread schedules ticks through the SDK.
        // This Parent loop is the sole owner of TCP and client_id private key.
        uint64_t current_seq = from_be64(net_seq);
        uint8_t current_chal[32];
        std::memcpy(current_chal, next_ratchet_chal, sizeof(current_chal));
        int64_t last_ok_hb_ms = steady_ms_now();
        int hb_fail_streak = 0;
        const int HB_FAIL_KILL = 5;
        bool ipc_open = true;

        // Keep a stalled Heartbeat transaction shorter than the independent
        // 8-second ProductWatchdog timeout. Authentication already completed.
        timeval hb_tv{3, 0};
        (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &hb_tv, sizeof(hb_tv));
        (void)setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &hb_tv, sizeof(hb_tv));

        std::cout << "[*] Product-managed Heartbeat enabled; interval "
                  << HB_INTERVAL_MS << " ms\n";

        auto perform_network_heartbeat = [&]() -> bool {
            LIC_PERF_SCOPE("product_managed_network_heartbeat");
            std::vector<uint8_t> hb_msg;
            const uint64_t net_hb_seq = to_be64(current_seq);
            hb_msg.insert(hb_msg.end(),
                          reinterpret_cast<const uint8_t*>(&net_hb_seq),
                          reinterpret_cast<const uint8_t*>(&net_hb_seq) + sizeof(net_hb_seq));
            hb_msg.insert(hb_msg.end(), current_chal, current_chal + sizeof(current_chal));

            std::vector<uint8_t> hb_sig;
            bool ok = client_id.sign_sha256(hb_msg, hb_sig);
            const uint8_t hb_req = MSG_RATCHET_REQ;
            const uint16_t net_hb_sig_len = htons(static_cast<uint16_t>(ok ? hb_sig.size() : 0));
            if (ok) {
                ok = send_all(sock, &hb_req, 1) &&
                     send_all(sock, &net_hb_seq, sizeof(net_hb_seq)) &&
                     send_all(sock, current_chal, sizeof(current_chal)) &&
                     send_all(sock, &net_hb_sig_len, sizeof(net_hb_sig_len)) &&
                     send_all(sock, hb_sig.data(), hb_sig.size());
            }

            uint8_t hb_resp = 0, hb_st = 1;
            if (ok) {
                ok = recv_all(sock, &hb_resp, 1) && recv_all(sock, &hb_st, 1) &&
                     hb_resp == MSG_RATCHET_RESP && hb_st == 0;
            }

            uint64_t next_net_seq = 0;
            uint8_t next_chal[32] = {};
            uint16_t net_ack_sig_len = 0;
            std::vector<uint8_t> ack_sig;
            if (ok) {
                ok = recv_all(sock, &next_net_seq, sizeof(next_net_seq)) &&
                     recv_all(sock, next_chal, sizeof(next_chal)) &&
                     recv_all(sock, &net_ack_sig_len, sizeof(net_ack_sig_len));
                if (ok) {
                    const size_t ack_len = ntohs(net_ack_sig_len);
                    // RSA-2048 signature should be 256 bytes; reject unreasonable lengths.
                    if (ack_len == 0 || ack_len > 4096) {
                        ok = false;
                    } else {
                        ack_sig.resize(ack_len);
                        ok = recv_all(sock, ack_sig.data(), ack_sig.size());
                    }
                }
            }

            if (ok) {
                std::vector<uint8_t> ack_blob;
                ack_blob.insert(ack_blob.end(),
                                reinterpret_cast<const uint8_t*>(&next_net_seq),
                                reinterpret_cast<const uint8_t*>(&next_net_seq) + sizeof(next_net_seq));
                ack_blob.insert(ack_blob.end(), next_chal, next_chal + sizeof(next_chal));
                ok = verify_server_signature(srv_master_pub, ack_blob, ack_sig);
            }

            if (ok) {
                current_seq = from_be64(next_net_seq);
                std::memcpy(current_chal, next_chal, sizeof(current_chal));
                last_ok_hb_ms = steady_ms_now();
                std::cout << "[TOKEN HEARTBEAT] OK | Seq=" << current_seq << "\n";
            }
            return ok;
        };

        while (true) {
            if (watchdog) watchdog->pulse();

            int st = 0;
            const pid_t child_state = waitpid(worker_pid, &st, WNOHANG);
            if (child_state > 0) {
                report_worker_exit(st);
                std::cout << "[*] Closing license session.\n";
                break;
            }
            if (child_state < 0 && errno != EINTR) break;

            if (steady_ms_now() - last_ok_hb_ms > SESSION_LEASE_MS) {
                std::cerr << "[SECURITY] Session lease expired. Killing product.\n";
                kill(-worker_pid, SIGKILL);
                break;
            }

            if (!ipc_open) {
                // The VSL SDK has closed its endpoint. Continue enforcing the
                // lease while allowing the product process to finish cleanup.
                usleep(250 * 1000);
                continue;
            }

            pollfd pfd{};
            pfd.fd = hb_ipc_fds[0];
            pfd.events = POLLIN | POLLHUP | POLLERR;
            const int poll_rc = poll(&pfd, 1, 250);
            if (poll_rc < 0) {
                if (errno == EINTR) continue;
                std::cerr << "[!] Heartbeat IPC poll failed: " << strerror(errno) << "\n";
                close(hb_ipc_fds[0]);
                hb_ipc_fds[0] = -1;
                ipc_open = false;
                continue;
            }
            if (poll_rc == 0) continue;

            if (pfd.revents & POLLIN) {
                uint8_t command = 0;
                const ssize_t n = recv(hb_ipc_fds[0], &command, sizeof(command), MSG_TRUNC);
                if (n == 0) {
                    close(hb_ipc_fds[0]);
                    hb_ipc_fds[0] = -1;
                    ipc_open = false;
                    continue;
                }

                bool tick_ok = (n == 1 && command == LICENSE_HB_IPC_TICK_REQUEST);
                if (tick_ok) tick_ok = perform_network_heartbeat();

                const uint8_t response = tick_ok
                    ? LICENSE_HB_IPC_TICK_SUCCESS
                    : LICENSE_HB_IPC_TICK_FAILURE;
                const ssize_t sent = send(hb_ipc_fds[0], &response, sizeof(response), MSG_NOSIGNAL);
                if (sent != static_cast<ssize_t>(sizeof(response))) {
                    close(hb_ipc_fds[0]);
                    hb_ipc_fds[0] = -1;
                    ipc_open = false;
                }

                if (tick_ok) {
                    hb_fail_streak = 0;
                } else {
                    ++hb_fail_streak;
                    std::cerr << "[!] Heartbeat failed (" << hb_fail_streak
                              << "/" << HB_FAIL_KILL << ")\n";
                    if (hb_fail_streak >= HB_FAIL_KILL) {
                        std::cerr << "[SECURITY] Too many consecutive HB failures. Killing product.\n";
                        kill(-worker_pid, SIGKILL);
                        break;
                    }
                }
            }

            if (ipc_open && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL))) {
                close(hb_ipc_fds[0]);
                hb_ipc_fds[0] = -1;
                ipc_open = false;
            }
        }

        if (hb_ipc_fds[0] >= 0) {
            close(hb_ipc_fds[0]);
            hb_ipc_fds[0] = -1;
        }
    }
    else {
        uint64_t current_seq = from_be64(net_seq);
        uint8_t current_chal[32];
        memcpy(current_chal, next_ratchet_chal, 32);
        int64_t last_ok_hb_ms = steady_ms_now();
        int hb_fail_streak = 0;
        const int HB_FAIL_KILL = 5;
        std::cout << "[*] Heartbeat interval " << HB_INTERVAL_MS << " ms\n";

        while (true) {
            for (int slept = 0; slept < HB_INTERVAL_MS; ) {
                int chunk = (HB_INTERVAL_MS - slept < 500) ? (HB_INTERVAL_MS - slept) : 500;
                usleep(static_cast<useconds_t>(chunk * 1000));
                slept += chunk;
                if (watchdog) watchdog->pulse();
                int st = 0;
                pid_t r = waitpid(worker_pid, &st, WNOHANG);
                if (r > 0) {
                    report_worker_exit(st);
                    std::cout << "[*] Closing license session.\n";
                    goto hb_done;
                }
                if (steady_ms_now() - last_ok_hb_ms > SESSION_LEASE_MS) {
                    std::cerr << "[SECURITY] Session lease expired. Killing product.\n";
                    kill(-worker_pid, SIGKILL);
                    goto hb_done;
                }
            }

            {
                int st = 0;
                if (waitpid(worker_pid, &st, WNOHANG) > 0) {
                    report_worker_exit(st);
                    std::cout << "[*] Closing license session.\n";
                    break;
                }
            }

            PerfScope perf_loader_hb("loader_managed_network_heartbeat");
            std::vector<uint8_t> hb_msg;
            uint64_t net_hb_seq = to_be64(current_seq);
            hb_msg.insert(hb_msg.end(), (uint8_t*)&net_hb_seq, (uint8_t*)&net_hb_seq + 8);
            hb_msg.insert(hb_msg.end(), current_chal, current_chal + 32);

            std::vector<uint8_t> hb_sig;
            bool ok = client_id.sign_sha256(hb_msg, hb_sig);
            uint8_t hb_req = MSG_RATCHET_REQ;
            uint16_t net_hb_sig_len = htons(static_cast<uint16_t>(ok ? hb_sig.size() : 0));
            if (ok) {
                ok = send_all(sock, &hb_req, 1) &&
                     send_all(sock, &net_hb_seq, 8) &&
                     send_all(sock, current_chal, 32) &&
                     send_all(sock, &net_hb_sig_len, 2) &&
                     send_all(sock, hb_sig.data(), hb_sig.size());
            }

            uint8_t hb_resp = 0, hb_st = 1;
            if (ok) {
                ok = recv_all(sock, &hb_resp, 1) && recv_all(sock, &hb_st, 1) &&
                     hb_resp == MSG_RATCHET_RESP && hb_st == 0;
            }

            uint64_t next_net_seq = 0;
            uint8_t next_chal[32];
            uint16_t net_ack_sig_len = 0;
            std::vector<uint8_t> ack_sig;
            if (ok) {
                ok = recv_all(sock, &next_net_seq, 8) &&
                     recv_all(sock, next_chal, 32) &&
                     recv_all(sock, &net_ack_sig_len, 2);
                if (ok) {
                    ack_sig.resize(ntohs(net_ack_sig_len));
                    ok = recv_all(sock, ack_sig.data(), ack_sig.size());
                }
            }
            if (ok) {
                std::vector<uint8_t> ack_blob;
                ack_blob.insert(ack_blob.end(), (uint8_t*)&next_net_seq, (uint8_t*)&next_net_seq + 8);
                ack_blob.insert(ack_blob.end(), next_chal, next_chal + 32);
                ok = verify_server_signature(srv_master_pub, ack_blob, ack_sig);
            }

            if (!ok) {
                hb_fail_streak++;
                std::cerr << "[!] Heartbeat failed (" << hb_fail_streak << "/" << HB_FAIL_KILL
                          << ") — product kept running\n";
                if (hb_fail_streak >= HB_FAIL_KILL) {
                    std::cerr << "[SECURITY] Too many consecutive HB failures. Killing product.\n";
                    kill(-worker_pid, SIGKILL);
                    break;
                }
                continue;
            }

            perf_loader_hb.stop();
            hb_fail_streak = 0;
            current_seq = from_be64(next_net_seq);
            memcpy(current_chal, next_chal, 32);
            last_ok_hb_ms = steady_ms_now();
            std::cout << "[TOKEN HEARTBEAT] OK | Seq=" << current_seq << "\n";
        }
    }

hb_done:
    cleanup_all_memfds();
    if (hb_ipc_fds[0] >= 0) close(hb_ipc_fds[0]);
    if (hb_ipc_fds[1] >= 0) close(hb_ipc_fds[1]);
    close(sock);
    EVP_PKEY_free(srv_master_pub);
    return 0;
}
