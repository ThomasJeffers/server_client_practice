// Generic Nexus-backed multi-product License Server.
// - Product/variant/version metadata and templates are read from the local Catalog.
// - Shared-library artifacts are fetched from a Nexus Raw Hosted repository at startup.
// - Artifacts are cached by exact filename and served through the existing encrypted protocol.
// - No product-specific names, entry points, or library dependencies are hard-coded here.
//
// Build dependencies: OpenSSL, SQLite, libcurl, nlohmann/json, pthreads.
// Database: SQLite by default (license.db); LICENSE_DB_PATH selects another path.

#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <string>
#include <cstring>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <thread>
#include <mutex>
#include <unordered_set>
#include <unordered_map>
#include <algorithm>
#include <queue>
#include <deque>
#include <functional>
#include <condition_variable>
#include <chrono>
#include <atomic>
#include <filesystem>
#include <memory>
#include <tuple>
#include <set>
#include <map>
#include <iterator>
#include <stdexcept>
#include <netinet/tcp.h>
#include <nlohmann/json.hpp>
#include <curl/curl.h>
#include <cctype>

// Server-side response-time policy (measured on server, not reported by client).
// AUTH: time from CHALLENGE_RESP send → AUTH_REQ fully received.
// HEARTBEAT: (time since last RATCHET_RESP) - expected 5000ms interval ≈ sign+RTT residual.
// Defaults sized for local USB + LAN; raise for WireGuard / higher RTT paths.
// Override at runtime: --max-token-ms N   --token-strikes N
static uint32_t TOKEN_RESPONSE_MAX_MS = 800;
static int      TOKEN_HINT_STRIKES_MAX = 5;
static const size_t MAX_RELEASE_FILE_BYTES = 128u * 1024u * 1024u;
// Multi-client / multi-session (lab-friendly defaults)
static size_t SERVER_WORKERS = 32;
static int MAX_CLIENTS  = 4;   // max distinct enrolled fingerprints
static int MAX_SESSIONS = 4;   // max concurrent active executions
static int g_active_sessions = 0;
static bool VERBOSE_TIMER = false; // gap/residual logs only if true or residual high


static int64_t steady_ms_now() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/x509.h>
#include <openssl/sha.h>
#include <openssl/kdf.h>
#include <sqlite3.h>

namespace fs = std::filesystem;
using json = nlohmann::json;

enum MsgType : uint8_t {
    MSG_CHALLENGE_REQ  = 1,
    MSG_CHALLENGE_RESP = 2,
    MSG_AUTH_EXEC_REQ  = 3,
    MSG_AUTH_EXEC_RESP = 4,
    // 5 and 6 are reserved (heartbeat/ratchet removed from the protocol).
    MSG_DEP_REQ        = 7,
    MSG_DEP_RESP       = 8,
    MSG_KEY_EXCH_REQ   = 9,
    MSG_KEY_EXCH_RESP  = 10,
    MSG_SECURITY_EVENT = 11,
    MSG_PROD_SLCT_REQ  = 12,
    MSG_PROD_SLCT_RESP = 13,
    MSG_HB_POLICY_REQ  = 14,
    MSG_HB_POLICY_RESP = 15,
    MSG_HB_TICK_REQ    = 16,
    MSG_HB_TICK_RESP   = 17
};

struct StaticFingerprint {
    std::string motherboard_serial;
    std::string bios_uuid;
    std::string vm_gen_id;
    std::string cpuid_sig;
    std::string pci_topology;
    std::string mac_address;
    std::string machine_id;

    bool operator==(const StaticFingerprint& other) const {
        return motherboard_serial == other.motherboard_serial &&
               bios_uuid == other.bios_uuid &&
               vm_gen_id == other.vm_gen_id &&
               cpuid_sig == other.cpuid_sig &&
               pci_topology == other.pci_topology &&
               mac_address == other.mac_address &&
               machine_id == other.machine_id;
    }
};

struct SessionRecord {
    uint8_t session_id[16];
    uint8_t server_challenge[32];
    time_t expires_at;
    bool challenge_consumed = false;
    int64_t issued_steady_ms = 0; // when CHALLENGE_RESP was sent (server clock)
};

struct LicenseState {
    bool enrolled = false;
    bool active_session = false; // legacy; prefer g_active_sessions
    bool revoked = false;
    std::string allowed_ip = "";
    std::string activation_code;
    bool activation_code_used = false;
    StaticFingerprint registered_static_fp;
    std::vector<uint8_t> registered_token_pub_der;
    uint64_t expected_seq = 0;
    uint8_t expected_ratchet_challenge[32];
    std::unordered_set<std::string> consumed_challenges_hex;
    std::unordered_map<std::string, SessionRecord> pending_sessions; // key = hex(session_id)
};

// ---------------------------------------------------------------------------
// Persistent license state (survives server restart)
// File format: simple length-prefixed binary records.
// ---------------------------------------------------------------------------
static const char* LICENSE_STATE_PATH = "license_state.dat";
sqlite3* g_db = nullptr;
uint64_t to_be64(uint64_t val);
uint64_t from_be64(uint64_t val);

// Heartbeat:
//# 1. Server-side feature switch. Default off preserves legacy session behavior.
static const int HB_EXPECTED_INTERVAL_MS = 5000;
static bool HEARTBEAT_MODE = false; // Runtime switch: --heartbeat-mode on|off\n"
static constexpr uint32_t HB_SERVER_STARTUP_GRACE_MS = 120000;
static constexpr uint32_t HB_SERVER_PRE_POLICY_GRACE_MS = 300000;
static constexpr uint32_t HB_SERVER_IO_TIMEOUT_MS = 5000;

static bool read_string(std::ifstream& in, std::string& s) {
    uint32_t n = 0;
    if (!in.read(reinterpret_cast<char*>(&n), 4)) return false;
    n = ntohl(n);
    if (n > 1024 * 1024) return false;
    s.resize(n);
    if (n && !in.read(&s[0], n)) return false;
    return true;
}

static void write_buf(std::ofstream& out, const std::vector<uint8_t>& b) {
    uint32_t n = htonl(static_cast<uint32_t>(b.size()));
    out.write(reinterpret_cast<const char*>(&n), 4);
    if (!b.empty())
        out.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size()));
}

static bool read_buf(std::ifstream& in, std::vector<uint8_t>& b) {
    uint32_t n = 0;
    if (!in.read(reinterpret_cast<char*>(&n), 4)) return false;
    n = ntohl(n);
    if (n > 1024 * 1024) return false;
    b.resize(n);
    if (n && !in.read(reinterpret_cast<char*>(b.data()), n)) return false;
    return true;
}

bool save_license_state();
bool load_license_state();

struct ProductPackage {
    std::string product_name;
    std::string variant;
    std::string version;

    std::shared_ptr<const std::vector<uint8_t>> main_binary;
    std::string main_name;

    std::vector<uint8_t> dependency_template;
    std::vector<uint8_t> execution_template;

    // Logical path -> immutable bytes. Templates and binaries share this map.
    // Binary buffers are shared globally by exact artifact filename so products
    // and versions that reference the same Nexus artifact do not duplicate RAM.
    std::unordered_map<std::string, std::shared_ptr<const std::vector<uint8_t>>> files;

};

using ReleaseKey = std::tuple<std::string, std::string, std::string>;
using ProductCatalog = std::map<ReleaseKey, std::shared_ptr<const ProductPackage>>;

std::mutex g_db_mtx;
std::mutex g_mtx;
LicenseState g_lic;
ProductCatalog g_catalog;

// v5: Dual token public keys (production)
// client_auth_pub  = used to verify AUTH signatures from the token
// product_unwrap_pub = used to RSA-wrap the per-grant product AES key
EVP_PKEY* g_client_auth_pub = nullptr;
EVP_PKEY* g_product_unwrap_pub = nullptr;
bool g_use_rsa_unwrap = false;   // true when a distinct unwrap pubkey was loaded

// RSA PKCS#1 v1.5 encrypt (matches ePass CKM_RSA_PKCS)
bool rsa_pkcs1_encrypt(EVP_PKEY* pub, const uint8_t* plain, size_t plain_len,
                       std::vector<uint8_t>& out) {
    if (!pub || !plain || plain_len == 0) return false;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pub, nullptr);
    if (!ctx) return false;
    bool ok = false;
    size_t outlen = 0;
    if (EVP_PKEY_encrypt_init(ctx) == 1 &&
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) == 1 &&
        EVP_PKEY_encrypt(ctx, nullptr, &outlen, plain, plain_len) == 1) {
        out.resize(outlen);
        if (EVP_PKEY_encrypt(ctx, out.data(), &outlen, plain, plain_len) == 1) {
            out.resize(outlen);
            ok = true;
        }
    }
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

// RSA-OAEP-SHA256 encrypt to SPKI DER public key (ephemeral client identity)
static bool rsa_oaep_encrypt_spki(const std::vector<uint8_t>& spki,
                                  const uint8_t* pt, size_t pt_len,
                                  std::vector<uint8_t>& ct) {
    const unsigned char* p = spki.data();
    EVP_PKEY* pub = d2i_PUBKEY(nullptr, &p, (long)spki.size());
    if (!pub) return false;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pub, nullptr);
    bool ok = EVP_PKEY_decrypt_init(ctx) == 1 &&
          EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) == 1 &&
          EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) == 1 &&
          EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) == 1;
    size_t outlen = 0;
    ok = ok && EVP_PKEY_encrypt(ctx, nullptr, &outlen, pt, pt_len) == 1;
    ct.resize(outlen);
    ok = ok && EVP_PKEY_encrypt(ctx, ct.data(), &outlen, pt, pt_len) == 1;
    if (ok) ct.resize(outlen);
    if (ctx) EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pub);
    return ok;
}

// Fingerprint of a public key (SHA-256 of SPKI DER) for dual-key identity check
std::string pubkey_fingerprint_hex(EVP_PKEY* pkey) {
    if (!pkey) return {};
    unsigned char* der = nullptr;
    int len = i2d_PUBKEY(pkey, &der);
    if (len <= 0 || !der) return {};
    uint8_t dig[32];
    unsigned int dlen = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    bool ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
              EVP_DigestUpdate(ctx, der, (size_t)len) == 1 &&
              EVP_DigestFinal_ex(ctx, dig, &dlen) == 1;
    if (ctx) EVP_MD_CTX_free(ctx);
    OPENSSL_free(der);
    if (!ok || dlen != 32) return {};
    static const char* hexd = "0123456789abcdef";
    std::string h;
    h.resize(64);
    for (int i = 0; i < 32; ++i) {
        h[i * 2]     = hexd[dig[i] >> 4];
        h[i * 2 + 1] = hexd[dig[i] & 0xf];
    }
    return h;
}
// Caller must hold g_mtx. This keeps the legacy audit snapshot update and
// its SQLite write atomic with respect to other AUTH handlers.
static bool save_license_state_locked() {
    std::lock_guard<std::mutex> db_lock(g_db_mtx);
    if (!g_db) return false;
    const char* sql =
        "UPDATE license_state SET enrolled=?, revoked=?, activation_code_used=?,"
        " allowed_ip=?, activation_code=?,"
        " mb_serial=?, bios_uuid=?, vm_gen_id=?, cpuid=?, pci_topo=?, mac_addr=?, machine_id=?,"
        " token_pub_der=?, expected_seq=?, ratchet_challenge=? WHERE id=1;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(g_db, sql, -1, &st, nullptr) != SQLITE_OK) return false;
    int i = 1;
    sqlite3_bind_int(st, i++, g_lic.enrolled ? 1 : 0);
    sqlite3_bind_int(st, i++, g_lic.revoked ? 1 : 0);
    sqlite3_bind_int(st, i++, g_lic.activation_code_used ? 1 : 0);
    sqlite3_bind_text(st, i++, g_lic.allowed_ip.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, i++, g_lic.activation_code.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, i++, g_lic.registered_static_fp.motherboard_serial.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, i++, g_lic.registered_static_fp.bios_uuid.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, i++, g_lic.registered_static_fp.vm_gen_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, i++, g_lic.registered_static_fp.cpuid_sig.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, i++, g_lic.registered_static_fp.pci_topology.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, i++, g_lic.registered_static_fp.mac_address.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, i++, g_lic.registered_static_fp.machine_id.c_str(), -1, SQLITE_TRANSIENT);
    if (g_lic.registered_token_pub_der.empty())
        sqlite3_bind_null(st, i++);
    else
        sqlite3_bind_blob(st, i++, g_lic.registered_token_pub_der.data(),
                          static_cast<int>(g_lic.registered_token_pub_der.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, i++, static_cast<long long>(g_lic.expected_seq));
    sqlite3_bind_blob(st, i++, g_lic.expected_ratchet_challenge, 32, SQLITE_TRANSIENT);
    bool ok = (sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    return ok;
}

bool load_license_state() {
    if (!g_db) return false;
    const char* sql = "SELECT enrolled, revoked, activation_code_used, allowed_ip, activation_code,"
        " mb_serial, bios_uuid, vm_gen_id, cpuid, pci_topo, mac_addr, machine_id,"
        " token_pub_der, expected_seq, ratchet_challenge FROM license_state WHERE id=1;";
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(g_db, sql, -1, &st, nullptr) != SQLITE_OK) return false;
    if (sqlite3_step(st) != SQLITE_ROW) { sqlite3_finalize(st); return false; }
    g_lic.enrolled = sqlite3_column_int(st, 0) != 0;
    g_lic.revoked = sqlite3_column_int(st, 1) != 0;
    g_lic.activation_code_used = sqlite3_column_int(st, 2) != 0;
    auto coltext = [&](int c) -> std::string {
        const unsigned char* t = sqlite3_column_text(st, c);
        return t ? std::string(reinterpret_cast<const char*>(t)) : std::string();
    };
    g_lic.allowed_ip = coltext(3);
    // activation_code from CLI/--activation-code is authoritative; DB value is audit-only
    (void)coltext(4);
    g_lic.registered_static_fp.motherboard_serial = coltext(5);
    g_lic.registered_static_fp.bios_uuid = coltext(6);
    g_lic.registered_static_fp.vm_gen_id = coltext(7);
    g_lic.registered_static_fp.cpuid_sig = coltext(8);
    g_lic.registered_static_fp.pci_topology = coltext(9);
    g_lic.registered_static_fp.mac_address = coltext(10);
    g_lic.registered_static_fp.machine_id = coltext(11);
    const void* blob = sqlite3_column_blob(st, 12);
    int blob_n = sqlite3_column_bytes(st, 12);
    if (blob && blob_n > 0)
        g_lic.registered_token_pub_der.assign(static_cast<const uint8_t*>(blob),
                                              static_cast<const uint8_t*>(blob) + blob_n);
    g_lic.expected_seq = static_cast<uint64_t>(sqlite3_column_int64(st, 13));
    const void* chal = sqlite3_column_blob(st, 14);
    int chal_n = sqlite3_column_bytes(st, 14);
    if (chal && chal_n == 32)
        memcpy(g_lic.expected_ratchet_challenge, chal, 32);
    g_lic.active_session = false;
    sqlite3_finalize(st);
    return g_lic.enrolled || g_lic.activation_code_used || g_lic.revoked;
}

// No long-term shared transport PSK. Session keys come from X25519 ECDH
// (MSG_KEY_EXCH_* before AUTH).

bool db_exec(const char* sql) {
    char* err = nullptr;
    if (sqlite3_exec(g_db, sql, nullptr, nullptr, &err) != SQLITE_OK) {
        std::cerr << "[DB] " << (err ? err : "error") << "\n";
        return false;
    }
    return true;
}

bool db_open(const char* path) {
    if (sqlite3_open_v2(path, &g_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK) {
        std::cerr << "[-] sqlite open failed\n";
        return false;
    }
    const char* schema =
        "CREATE TABLE IF NOT EXISTS license_state ("
        "  id INTEGER PRIMARY KEY CHECK (id = 1),"
        "  enrolled INTEGER NOT NULL DEFAULT 0,"
        "  revoked INTEGER NOT NULL DEFAULT 0,"
        "  activation_code_used INTEGER NOT NULL DEFAULT 0,"
        "  allowed_ip TEXT,"
        "  activation_code TEXT,"
        "  mb_serial TEXT, bios_uuid TEXT, vm_gen_id TEXT,"
        "  cpuid TEXT, pci_topo TEXT, mac_addr TEXT, machine_id TEXT,"
        "  token_pub_der BLOB,"
        "  expected_seq INTEGER NOT NULL DEFAULT 0,"
        "  ratchet_challenge BLOB"
        ");"
        "CREATE TABLE IF NOT EXISTS audit_log ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  ts INTEGER NOT NULL,"
        "  event TEXT NOT NULL,"
        "  detail TEXT"
        ");"
        "CREATE TABLE IF NOT EXISTS ip_latency_hints ("
        "  ip TEXT PRIMARY KEY,"
        "  hint_count INTEGER NOT NULL DEFAULT 0,"
        "  last_hint_ts INTEGER,"
        "  last_latency_ms INTEGER"
        ");"
        "CREATE TABLE IF NOT EXISTS enrolled_clients ("
        "  fp_key TEXT PRIMARY KEY,"
        "  machine_id TEXT,"
        "  mb_serial TEXT,"
        "  bios_uuid TEXT,"
        "  last_ip TEXT,"
        "  request_count INTEGER NOT NULL DEFAULT 0,"
        "  last_seen_ts INTEGER,"
        "  revoked INTEGER NOT NULL DEFAULT 0"
        ");"
        "CREATE TABLE IF NOT EXISTS ip_request_stats ("
        "  ip TEXT PRIMARY KEY,"
        "  request_count INTEGER NOT NULL DEFAULT 0,"
        "  auth_ok_count INTEGER NOT NULL DEFAULT 0,"
        "  auth_deny_count INTEGER NOT NULL DEFAULT 0,"
        "  last_seen_ts INTEGER"
        ");"
        "INSERT OR IGNORE INTO license_state (id) VALUES (1);";
    if (!db_exec(schema))
        return false;

    // CREATE TABLE IF NOT EXISTS does not update an existing table.  Migrate
    // databases created by older builds so db_authorize_client can safely use
    // the revoked column without requiring a manual SQLite command.
    bool has_revoked = false;
    sqlite3_stmt* columns = nullptr;
    if (sqlite3_prepare_v2(g_db, "PRAGMA table_info(enrolled_clients);",
                           -1, &columns, nullptr) != SQLITE_OK) {
        std::cerr << "[DB] PRAGMA table_info(enrolled_clients) failed: "
                  << sqlite3_errmsg(g_db) << "\n";
        return false;
    }
    while (sqlite3_step(columns) == SQLITE_ROW) {
        const unsigned char* name = sqlite3_column_text(columns, 1);
        if (name && std::strcmp(reinterpret_cast<const char*>(name), "revoked") == 0) {
            has_revoked = true;
            break;
        }
    }
    sqlite3_finalize(columns);

    if (!has_revoked &&
        !db_exec("ALTER TABLE enrolled_clients ADD COLUMN revoked INTEGER NOT NULL DEFAULT 0;")) {
        std::cerr << "[DB] Failed to migrate enrolled_clients.revoked: "
                  << sqlite3_errmsg(g_db) << "\n";
        return false;
    }
    return true;
}

// Returns updated hint count for IP after recording one slow-response hint.
int db_add_latency_hint(const std::string& ip, uint32_t latency_ms) {
    if (!g_db) return 0;
    sqlite3_stmt* st = nullptr;
    int count = 0;
    if (sqlite3_prepare_v2(g_db,
            "SELECT hint_count FROM ip_latency_hints WHERE ip=?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, ip.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW)
            count = sqlite3_column_int(st, 0);
        sqlite3_finalize(st);
    }
    count += 1;
    const char* upsert =
        "INSERT INTO ip_latency_hints(ip, hint_count, last_hint_ts, last_latency_ms) VALUES(?,?,?,?) "
        "ON CONFLICT(ip) DO UPDATE SET hint_count=excluded.hint_count, "
        "last_hint_ts=excluded.last_hint_ts, last_latency_ms=excluded.last_latency_ms;";
    if (sqlite3_prepare_v2(g_db, upsert, -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, ip.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 2, count);
        sqlite3_bind_int64(st, 3, static_cast<long long>(time(nullptr)));
        sqlite3_bind_int(st, 4, static_cast<int>(latency_ms));
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
    return count;
}

int db_get_latency_hints(const std::string& ip) {
    if (!g_db) return 0;
    sqlite3_stmt* st = nullptr;
    int count = 0;
    if (sqlite3_prepare_v2(g_db,
            "SELECT hint_count FROM ip_latency_hints WHERE ip=?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, ip.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW)
            count = sqlite3_column_int(st, 0);
        sqlite3_finalize(st);
    }
    return count;
}

// Good sample: decay one hint (floor 0)
void db_decay_latency_hint(const std::string& ip) {
    if (!g_db) return;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(g_db,
            "UPDATE ip_latency_hints SET hint_count = CASE WHEN hint_count>0 THEN hint_count-1 ELSE 0 END "
            "WHERE ip=?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, ip.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
}

uint64_t to_be64(uint64_t val) {
    return ((uint64_t)htonl(val & 0xFFFFFFFFULL) << 32) | htonl(val >> 32);
}

uint64_t from_be64(uint64_t val) {
    return ((uint64_t)ntohl(val & 0xFFFFFFFFULL) << 32) | ntohl(val >> 32);
}

std::string bytes_to_hex(const uint8_t* data, size_t len) {
    static const char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(hex[(data[i] >> 4) & 0xF]);
        out.push_back(hex[data[i] & 0xF]);
    }
    return out;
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

std::vector<uint8_t> read_file(const char* path) {
    std::ifstream f(path, std::ios::binary);
    if (!f.is_open()) return {};
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

struct NexusSettings {
    std::string base_url;
    std::string repository = "licensing-binaries";
    std::string username;
    std::string password;
};

static NexusSettings g_nexus;

static bool load_nexus_settings_from_environment() {
    const char* url = std::getenv("LIC_NEXUS_URL");
    const char* repo = std::getenv("LIC_NEXUS_REPOSITORY");
    const char* user = std::getenv("LIC_NEXUS_USERNAME");
    const char* pass = std::getenv("LIC_NEXUS_PASSWORD");

    if (!url || !*url) {
        std::cerr << "[-] Set LIC_NEXUS_URL (for example http://172.30.104.235:8081).\n";
        return false;
    }
    g_nexus.base_url = url;
    while (!g_nexus.base_url.empty() && g_nexus.base_url.back() == '/')
        g_nexus.base_url.pop_back();

    if (g_nexus.base_url.rfind("http://", 0) != 0 &&
        g_nexus.base_url.rfind("https://", 0) != 0) {
        std::cerr << "[-] LIC_NEXUS_URL must start with http:// or https://.\n";
        return false;
    }
    if (repo && *repo) g_nexus.repository = repo;
    if (user) g_nexus.username = user;
    if (pass) g_nexus.password = pass;
    if (g_nexus.username.empty() != g_nexus.password.empty()) {
        std::cerr << "[-] Set both LIC_NEXUS_USERNAME and LIC_NEXUS_PASSWORD, or neither.\n";
        return false;
    }
    if (g_nexus.repository.empty() ||
        !std::all_of(g_nexus.repository.begin(), g_nexus.repository.end(), [](unsigned char ch) {
            return std::isalnum(ch) || ch == '-' || ch == '_' || ch == '.';
        })) {
        std::cerr << "[-] Invalid LIC_NEXUS_REPOSITORY.\n";
        return false;
    }
    return true;
}

struct NexusWriteContext {
    std::vector<uint8_t>* bytes = nullptr;
    size_t maximum = 0;
};

static size_t nexus_write_callback(char* ptr, size_t size, size_t nmemb, void* opaque) {
    if (!opaque || !ptr || (size != 0 && nmemb > SIZE_MAX / size)) return 0;
    const size_t count = size * nmemb;
    auto* ctx = static_cast<NexusWriteContext*>(opaque);
    if (!ctx->bytes || count > ctx->maximum - std::min(ctx->maximum, ctx->bytes->size()))
        return 0;
    try {
        ctx->bytes->insert(ctx->bytes->end(),
                           reinterpret_cast<uint8_t*>(ptr),
                           reinterpret_cast<uint8_t*>(ptr) + count);
    } catch (...) {
        // Never allow a C++ allocation exception to unwind through libcurl's C callback.
        return 0;
    }
    return count;
}

static bool fetch_binary_from_nexus(const std::string& logical_path,
                                    std::vector<uint8_t>& out) {
    out.clear();
    const std::string filename = fs::path(logical_path).filename().string();
    if (filename.empty() || filename == "." || filename == ".." ||
        filename.find('/') != std::string::npos || filename.find('\\') != std::string::npos) {
        std::cerr << "[-] Invalid binary filename in dependency template: " << logical_path << "\n";
        return false;
    }

    for (unsigned char ch : filename) {
        if (ch == '/' || ch == '\\' || std::iscntrl(ch)) {
            std::cerr << "[-] Unsafe character in Nexus artifact filename: " << filename << "\n";
            return false;
        }
    }

    const unsigned char first = static_cast<unsigned char>(filename.front());
    std::string bucket;
    if (std::isalpha(first)) bucket.assign(1, static_cast<char>(std::tolower(first)));
    else if (std::isdigit(first)) bucket = "0-9";
    else bucket = "_other";

    CURL* curl = curl_easy_init();
    if (!curl) {
        std::cerr << "[-] curl_easy_init failed while fetching " << filename << "\n";
        return false;
    }
    char* escaped = curl_easy_escape(curl, filename.c_str(), 0);
    if (!escaped) {
        curl_easy_cleanup(curl);
        std::cerr << "[-] Could not URL-encode Nexus artifact name: " << filename << "\n";
        return false;
    }

    const std::string url = g_nexus.base_url + "/repository/" + g_nexus.repository +
                            "/" + bucket + "/" + escaped;
    curl_free(escaped);

    NexusWriteContext ctx{&out, MAX_RELEASE_FILE_BYTES};
    char error_buffer[CURL_ERROR_SIZE] = {};
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
    curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 15L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 300L);
    curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1024L);
    curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, 60L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, nexus_write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &ctx);
    curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, error_buffer);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "license-server/1.0");
    if (!g_nexus.username.empty()) {
        curl_easy_setopt(curl, CURLOPT_HTTPAUTH, CURLAUTH_BASIC);
        curl_easy_setopt(curl, CURLOPT_USERNAME, g_nexus.username.c_str());
        curl_easy_setopt(curl, CURLOPT_PASSWORD, g_nexus.password.c_str());
    }

    const CURLcode rc = curl_easy_perform(curl);
    long http_status = 0;
    (void)curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_status);
    const std::string error = error_buffer[0] ? error_buffer : curl_easy_strerror(rc);
    curl_easy_cleanup(curl);

    if (rc != CURLE_OK || http_status != 200 || out.empty()) {
        std::cerr << "[-] Nexus download failed for " << filename
                  << " (HTTP " << http_status << ", " << error << ")\n";
        out.clear();
        return false;
    }

    std::cout << "[NEXUS] Retrieved " << filename << " (" << out.size() << " bytes)\n";
    return true;
}

static std::mutex g_nexus_binary_cache_mutex;
static std::unordered_map<std::string, std::shared_ptr<const std::vector<uint8_t>>> g_nexus_binary_cache;

static bool fetch_cached_binary_from_nexus(
    const std::string& logical_path,
    std::shared_ptr<const std::vector<uint8_t>>& out) {
    out.reset();
    const std::string filename = fs::path(logical_path).filename().string();
    if (filename.empty() || filename == "." || filename == "..") return false;

    {
        std::lock_guard<std::mutex> lock(g_nexus_binary_cache_mutex);
        const auto it = g_nexus_binary_cache.find(filename);
        if (it != g_nexus_binary_cache.end()) {
            out = it->second;
            return true;
        }
    }

    std::vector<uint8_t> downloaded;
    if (!fetch_binary_from_nexus(logical_path, downloaded)) return false;
    auto candidate = std::make_shared<const std::vector<uint8_t>>(std::move(downloaded));

    {
        std::lock_guard<std::mutex> lock(g_nexus_binary_cache_mutex);
        const auto inserted = g_nexus_binary_cache.emplace(filename, candidate);
        out = inserted.first->second; // Reuse a concurrent fetch if one won the race.
    }
    return true;
}


static bool is_safe_relative_logical_path(const std::string& value, fs::path& rel) {
    rel = fs::path(value);
    if (value.empty() || rel.empty() || rel.is_absolute() || value.size() > 256)
        return false;
    for (const auto& part : rel) {
        if (part.empty() || part == "." || part == "..") return false;
    }
    return true;
}

static bool path_is_within(const fs::path& root, const fs::path& candidate) {
    auto r = root.begin();
    auto c = candidate.begin();
    for (; r != root.end() && c != candidate.end(); ++r, ++c) {
        if (*r != *c) return false;
    }
    return r == root.end();
}

static bool load_release_directory(
    const fs::path& release_directory,
    const std::string& product_name,
    const std::string& variant,
    const std::string& version,
    ProductPackage& out
) {
    try {
        const fs::path root = fs::canonical(release_directory);
        out.product_name = product_name;
        out.variant = variant;
        out.version = version;

        const fs::path dep_path = root / "dependency_template.json";
        const fs::path exec_path = root / "execution_template.json";
        out.dependency_template = read_file(dep_path.c_str());
        out.execution_template = read_file(exec_path.c_str());
        if (out.dependency_template.empty() || out.execution_template.empty()) {
            std::cerr << "[-] Missing/empty variant templates in " << root << "\n";
            return false;
        }

        const json dep = json::parse(std::string(out.dependency_template.begin(), out.dependency_template.end()));
        const json exec = json::parse(std::string(out.execution_template.begin(), out.execution_template.end()));

        if (dep.at("schema_version").get<int>() != 1 ||
            exec.at("schema_version").get<int>() != 1) {
            std::cerr << "[-] Unsupported template schema version in " << root << "\n";
            return false;
        }

        auto template_matches_release = [&](const json& doc) -> bool {
            if (!doc.is_object() || !doc.contains("product") || !doc.contains("version"))
                return false;
            if (!doc.at("product").is_string() || !doc.at("version").is_string())
                return false;
            if (doc.at("product").get<std::string>() != product_name ||
                doc.at("version").get<std::string>() != version)
                return false;

            // Variant is optional at the product level. If this release has no
            // variant, accept either an omitted field or an explicit empty string.
            if (variant.empty()) {
                if (!doc.contains("variant")) return true;
                return doc.at("variant").is_string() && doc.at("variant").get<std::string>().empty();
            }
            return doc.contains("variant") && doc.at("variant").is_string() &&
                   doc.at("variant").get<std::string>() == variant;
        };
        if (!template_matches_release(dep) || !template_matches_release(exec)) {
            std::cerr << "[-] Template product/variant/version mismatch in " << root << "\n";
            return false;
        }

        const std::string main_path = exec.at("runtime").at("library").get<std::string>();
        if (main_path.empty() || main_path.size() > 256) {
            std::cerr << "[-] Invalid runtime.library path in " << root << "\n";
            return false;
        }

        std::unordered_set<int> seen_ids;
        std::unordered_set<std::string> seen_paths;
        bool main_found = false;

        if (!dep.contains("server_files") || !dep.at("server_files").is_array()) {
            std::cerr << "[-] dependency_template.json must contain a server_files array in " << root << "\n";
            return false;
        }

        for (const auto& item : dep.at("server_files")) {
            const int id = item.at("id").get<int>();
            const std::string logical_path = item.at("path").get<std::string>();
            const std::string type = item.at("type").get<std::string>();

            if (!seen_ids.insert(id).second || !seen_paths.insert(logical_path).second) {
                std::cerr << "[-] Duplicate file ID/path in " << root << "\n";
                return false;
            }
            if (logical_path == "dependency_template.json" || logical_path == "execution_template.json") {
                std::cerr << "[-] Template filenames are reserved logical paths\n";
                return false;
            }
            if (type != "shared_library") {
                std::cerr << "[-] server_files may contain binaries only; remove configuration entry '"
                          << logical_path << "' from " << root << "\n";
                return false;
            }

            fs::path rel;
            if (!is_safe_relative_logical_path(logical_path, rel)) {
                std::cerr << "[-] Invalid logical binary path '" << logical_path << "' in " << root << "\n";
                return false;
            }

            std::shared_ptr<const std::vector<uint8_t>> data;
            if (!fetch_cached_binary_from_nexus(logical_path, data) || !data) return false;
            if (data->empty() || data->size() > MAX_RELEASE_FILE_BYTES) {
                std::cerr << "[-] Nexus artifact is empty or exceeds the 128 MiB release-file limit: "
                          << logical_path << "\n";
                return false;
            }

            if (logical_path == main_path) {
                if (main_found) {
                    std::cerr << "[-] runtime.library must match exactly one shared_library entry\n";
                    return false;
                }
                out.main_binary = std::move(data);
                out.main_name = logical_path;
                main_found = true;
            } else {
                out.files.emplace(logical_path, std::move(data));
            }
        }

        if (!main_found) {
            std::cerr << "[-] runtime.library path '" << main_path
                      << "' does not exactly match a server_files[].path in " << root << "\n";
            return false;
        }

        // The current client requests these two exact names through MSG_DEP_REQ.
        out.files.emplace("dependency_template.json",
                          std::make_shared<const std::vector<uint8_t>>(out.dependency_template));
        out.files.emplace("execution_template.json",
                          std::make_shared<const std::vector<uint8_t>>(out.execution_template));

        std::cout << "[CATALOG] Loaded " << product_name << "/"
                  << (variant.empty() ? "-" : variant) << "/" << version
                  << " | main=" << out.main_name << " | dep-files=" << out.files.size() << "\n";
        return true;
    } catch (const std::exception& e) {
        std::cerr << "[-] Release loading failed for " << product_name << "/" << variant
                  << "/" << version << ": " << e.what() << "\n";
        return false;
    }
}

static std::string variant_enable_key(const std::string& product, const std::string& variant) {
    return product + ":" + variant;
}

static bool load_product_catalog(
    const std::string& products_dir,
    const std::map<std::string, bool>& variant_overrides,
    ProductCatalog& catalog
) {
    std::error_code ec;
    const fs::path catalog_root = fs::canonical(products_dir, ec);
    if (ec || !fs::is_directory(catalog_root)) {
        std::cerr << "[-] --products-dir is not a readable catalog directory: " << products_dir << "\n";
        return false;
    }

    std::set<std::string> loaded_variant_keys;
    auto variant_is_enabled = [&](const std::string& product,
                                  const std::string& variant) -> bool {
        const auto it = variant_overrides.find(variant_enable_key(product, variant));
        return it == variant_overrides.end() ? true : it->second;
    };

    auto load_versions = [&](const fs::path& product_root,
                             const fs::path& versions_root,
                             const std::string& product,
                             const std::string& variant) -> bool {
        std::error_code scan_ec;
        for (const auto& version_entry : fs::directory_iterator(versions_root, scan_ec)) {
            if (scan_ec) break;
            if (!version_entry.is_directory()) continue;
            const std::string version = version_entry.path().filename().string();
            if (version.empty() || version[0] == '.') continue;

            const fs::path release_dir = fs::canonical(version_entry.path(), scan_ec);
            if (scan_ec || !path_is_within(product_root, release_dir)) continue;

            ProductPackage package;
            if (!load_release_directory(
                    release_dir, product, variant, version, package)) {
                return false;
            }

            if (!variant.empty()) loaded_variant_keys.insert(variant_enable_key(product, variant));
            ReleaseKey key{product, variant, version};
            if (!catalog.emplace(
                    key, std::make_shared<const ProductPackage>(std::move(package))).second) {
                std::cerr << "[-] Duplicate catalog key: " << product << "/"
                          << (variant.empty() ? "-" : variant) << "/" << version << "\n";
                return false;
            }
        }
        if (scan_ec) {
            std::cerr << "[-] Cannot scan versions under " << versions_root
                      << ": " << scan_ec.message() << "\n";
            return false;
        }
        return true;
    };

    try {
        for (const auto& product_entry : fs::directory_iterator(catalog_root)) {
            if (!product_entry.is_directory()) continue;
            const std::string product = product_entry.path().filename().string();
            if (product.empty() || product[0] == '.') continue;

            const fs::path product_root = fs::canonical(product_entry.path(), ec);
            if (ec || !path_is_within(catalog_root, product_root)) continue;

            // Product without a variant:
            //   <catalog>/<product>/versions/<version>/{dependency,execution}_template.json
            const fs::path plain_versions = product_root / "versions";
            if (fs::is_directory(plain_versions)) {
                if (!load_versions(product_root, fs::canonical(plain_versions), product, ""))
                    return false;
            }

            // Product with optional variants:
            //   <catalog>/<product>/variants/<variant>/versions/<version>/...
            const fs::path variants_root = product_root / "variants";
            if (fs::is_directory(variants_root)) {
                for (const auto& variant_entry : fs::directory_iterator(variants_root)) {
                    if (!variant_entry.is_directory()) continue;
                    const std::string variant = variant_entry.path().filename().string();
                    if (variant.empty() || variant[0] == '.' ||
                        !variant_is_enabled(product, variant)) continue;

                    const fs::path variant_root = fs::canonical(variant_entry.path(), ec);
                    if (ec || !path_is_within(variants_root, variant_root)) continue;
                    fs::path versions_root = variant_root / "versions";
                    if (!fs::is_directory(versions_root))
                        versions_root = variant_root; // legacy-compatible layout
                    if (!load_versions(product_root, fs::canonical(versions_root), product, variant))
                        return false;
                }
            } else {
                // Backward compatibility with <product>/<variant>/<version>/...
                for (const auto& variant_entry : fs::directory_iterator(product_root)) {
                    if (!variant_entry.is_directory()) continue;
                    const std::string variant = variant_entry.path().filename().string();
                    if (variant == "general" || variant == "generals" || variant == "versions" ||
                        variant.empty() || variant[0] == '.' ||
                        !variant_is_enabled(product, variant)) continue;

                    const fs::path variant_root = fs::canonical(variant_entry.path(), ec);
                    if (ec || !path_is_within(product_root, variant_root)) continue;
                    if (!load_versions(product_root, variant_root, product, variant)) return false;
                }
            }
        }
    } catch (const fs::filesystem_error& e) {
        std::cerr << "[-] Product catalog scan failed: " << e.what() << "\n";
        return false;
    }

    for (const auto& item : variant_overrides) {
        if (item.second && !loaded_variant_keys.count(item.first)) {
            std::cerr << "[-] Explicitly enabled variant has no valid release: "
                      << item.first << "\n";
            return false;
        }
    }

    if (catalog.empty()) {
        std::cerr << "[-] No product releases found in catalog: " << products_dir << "\n";
        return false;
    }
    return true;
}

std::string basename_str(const std::string& path) {
    size_t pos = path.find_last_of('/');
    if (pos == std::string::npos) return path;
    return path.substr(pos + 1);
}

// =========================================================================
// Standard AES-256-GCM (replaces custom ARX stream + HMAC)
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

// ---------------------------------------------------------------------------
// X25519 ephemeral ECDH + HKDF-SHA256 → 32-byte session AEAD key
// Replaces reliance on the long-term transport PSK for product/DEP protection
// after mutual authentication.
// ---------------------------------------------------------------------------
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
        // HKDF-SHA256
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

bool parse_static_fingerprint(const std::string& raw, StaticFingerprint& out) {
    std::istringstream iss(raw);
    std::string line;
    bool seen_mb = false, seen_uuid = false, seen_vm = false, seen_cpu = false;
    bool seen_pci = false, seen_mac = false, seen_mid = false;
    while (std::getline(iss, line)) {
        auto pos = line.find('=');
        if (pos == std::string::npos) continue;
        std::string k = line.substr(0, pos);
        std::string v = line.substr(pos + 1);
        // Reject duplicate keys (prevents field-count inflation)
        if (k == "MB_SERIAL") {
            if (seen_mb) return false;
            out.motherboard_serial = v; seen_mb = true;
        } else if (k == "BIOS_UUID") {
            if (seen_uuid) return false;
            out.bios_uuid = v; seen_uuid = true;
        } else if (k == "VM_GEN_ID") {
            if (seen_vm) return false;
            out.vm_gen_id = v; seen_vm = true;
        } else if (k == "CPUID") {
            if (seen_cpu) return false;
            out.cpuid_sig = v; seen_cpu = true;
        } else if (k == "PCI_TOPO") {
            if (seen_pci) return false;
            out.pci_topology = v; seen_pci = true;
        } else if (k == "MAC_ADDR") {
            if (seen_mac) return false;
            out.mac_address = v; seen_mac = true;
        } else if (k == "MACHINE_ID") {
            if (seen_mid) return false;
            out.machine_id = v; seen_mid = true;
        }
    }
    return seen_mb && seen_uuid && seen_vm && seen_cpu && seen_pci && seen_mac && seen_mid;
}

bool verify_token_sig(const std::vector<uint8_t>& pub_der, const std::vector<uint8_t>& msg, const std::vector<uint8_t>& sig) {
    const uint8_t* p = pub_der.data();
    EVP_PKEY* pub = d2i_PUBKEY(nullptr, &p, static_cast<long>(pub_der.size()));
    if (!pub) return false;

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    bool ok = false;
    if (EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, pub) == 1) {
        EVP_DigestVerifyUpdate(ctx, msg.data(), msg.size());
        if (EVP_DigestVerifyFinal(ctx, sig.data(), sig.size()) == 1) ok = true;
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pub);
    return ok;
}

enum class ClientAuthResult { NewClient, ExistingClient, RevokedClient, ClientLimit, DatabaseError };

// One atomic transaction protects the enrollment limit when two clients AUTH
// at the same time. Revocation belongs to one fingerprint, not the whole server.
static std::string fp_key_of(const StaticFingerprint& fp);

static ClientAuthResult db_authorize_client(
    const StaticFingerprint& fp,
    const std::string& ip,
    int max_clients,
    std::string& out_fp_key
) {
    std::lock_guard<std::mutex> db_lock(g_db_mtx);
    if (!g_db) return ClientAuthResult::DatabaseError;
    out_fp_key = fp_key_of(fp);
    if (out_fp_key.empty()) return ClientAuthResult::DatabaseError;

    if (sqlite3_exec(g_db, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK)
        return ClientAuthResult::DatabaseError;

    ClientAuthResult result = ClientAuthResult::DatabaseError;
    bool found = false;
    bool revoked = false;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(g_db,
            "SELECT revoked FROM enrolled_clients WHERE fp_key=?;", -1, &st, nullptr) != SQLITE_OK) {
        sqlite3_exec(g_db, "ROLLBACK;", nullptr, nullptr, nullptr);
        return ClientAuthResult::DatabaseError;
    }
    sqlite3_bind_text(st, 1, out_fp_key.c_str(), -1, SQLITE_TRANSIENT);
    const int select_rc = sqlite3_step(st);
    if (select_rc == SQLITE_ROW) {
        found = true;
        revoked = sqlite3_column_int(st, 0) != 0;
    } else if (select_rc != SQLITE_DONE) {
        sqlite3_finalize(st);
        sqlite3_exec(g_db, "ROLLBACK;", nullptr, nullptr, nullptr);
        return ClientAuthResult::DatabaseError;
    }
    sqlite3_finalize(st);
    st = nullptr;

    if (found && revoked) {
        result = ClientAuthResult::RevokedClient;
    } else if (found) {
        const char* sql =
            "UPDATE enrolled_clients SET last_ip=?, request_count=request_count+1, last_seen_ts=? "
            "WHERE fp_key=?;";
        if (sqlite3_prepare_v2(g_db, sql, -1, &st, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, ip.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(st, 2, static_cast<long long>(time(nullptr)));
            sqlite3_bind_text(st, 3, out_fp_key.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(st) == SQLITE_DONE) result = ClientAuthResult::ExistingClient;
            sqlite3_finalize(st);
        }
    } else {
        int count = 0;
        bool count_ok = false;

        if (sqlite3_prepare_v2(g_db, "SELECT COUNT(*) FROM enrolled_clients;", -1, &st, nullptr) == SQLITE_OK) {
            const int count_rc = sqlite3_step(st);
            if (count_rc == SQLITE_ROW) {
                count = sqlite3_column_int(st, 0);
                count_ok = true;
            }
            sqlite3_finalize(st);
            st = nullptr;
        }

        if (!count_ok) {
            result = ClientAuthResult::DatabaseError;
        } else if (count >= max_clients) {
            result = ClientAuthResult::ClientLimit;
        } else {
            const char* sql =
                "INSERT INTO enrolled_clients(fp_key,machine_id,mb_serial,bios_uuid,last_ip,request_count,last_seen_ts,revoked) "
                "VALUES(?,?,?,?,?,1,?,0);";
            if (sqlite3_prepare_v2(g_db, sql, -1, &st, nullptr) == SQLITE_OK) {
                sqlite3_bind_text(st, 1, out_fp_key.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(st, 2, fp.machine_id.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(st, 3, fp.motherboard_serial.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(st, 4, fp.bios_uuid.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(st, 5, ip.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_int64(st, 6, static_cast<long long>(time(nullptr)));
                if (sqlite3_step(st) == SQLITE_DONE) {
                    result = ClientAuthResult::NewClient;
                } else {
                    result = ClientAuthResult::DatabaseError;
                }
                sqlite3_finalize(st);
                st = nullptr;
            } else {
                result = ClientAuthResult::DatabaseError;
            }
        }
    }

    if (result == ClientAuthResult::NewClient || result == ClientAuthResult::ExistingClient) {
        if (sqlite3_exec(g_db, "COMMIT;", nullptr, nullptr, nullptr) != SQLITE_OK) {
            sqlite3_exec(g_db, "ROLLBACK;", nullptr, nullptr, nullptr);
            return ClientAuthResult::DatabaseError;
        }
    } else {
        sqlite3_exec(g_db, "ROLLBACK;", nullptr, nullptr, nullptr);
    }
    return result;
}



std::vector<uint8_t> sign_with_server_master(EVP_PKEY* master_priv, const std::vector<uint8_t>& msg) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    size_t sig_len = 0;
    EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, master_priv);
    EVP_DigestSignUpdate(ctx, msg.data(), msg.size());
    EVP_DigestSignFinal(ctx, nullptr, &sig_len);
    std::vector<uint8_t> sig(sig_len);
    EVP_DigestSignFinal(ctx, sig.data(), &sig_len);
    sig.resize(sig_len);
    EVP_MD_CTX_free(ctx);
    return sig;
}


// ---- Multi-client helpers ----
static std::string fp_key_of(const StaticFingerprint& fp) {
    return fp.machine_id + "|" + fp.bios_uuid + "|" + fp.motherboard_serial;
}

static int db_enrolled_client_count() {
    if (!g_db) return 0;
    sqlite3_stmt* st = nullptr;
    int n = 0;
    if (sqlite3_prepare_v2(g_db, "SELECT COUNT(*) FROM enrolled_clients;", -1, &st, nullptr) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) n = sqlite3_column_int(st, 0);
        sqlite3_finalize(st);
    }
    return n;
}

static bool db_client_is_enrolled(const std::string& fp_key) {
    if (!g_db || fp_key.empty()) return false;
    sqlite3_stmt* st = nullptr;
    bool ok = false;
    if (sqlite3_prepare_v2(g_db, "SELECT 1 FROM enrolled_clients WHERE fp_key=?;", -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, fp_key.c_str(), -1, SQLITE_TRANSIENT);
        ok = (sqlite3_step(st) == SQLITE_ROW);
        sqlite3_finalize(st);
    }
    return ok;
}

static void db_upsert_enrolled_client(const StaticFingerprint& fp, const std::string& ip) {
    if (!g_db) return;
    std::string key = fp_key_of(fp);
    int64_t now = (int64_t)time(nullptr);
    sqlite3_stmt* st = nullptr;
    const char* sql =
        "INSERT INTO enrolled_clients(fp_key, machine_id, mb_serial, bios_uuid, last_ip, request_count, last_seen_ts) "
        "VALUES(?,?,?,?,?,1,?) "
        "ON CONFLICT(fp_key) DO UPDATE SET "
        " last_ip=excluded.last_ip, "
        " request_count=enrolled_clients.request_count+1, "
        " last_seen_ts=excluded.last_seen_ts;";
    if (sqlite3_prepare_v2(g_db, sql, -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, key.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, fp.machine_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, fp.motherboard_serial.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 4, fp.bios_uuid.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 5, ip.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(st, 6, now);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
}

static void db_touch_ip_request(const std::string& ip, bool auth_ok, bool auth_deny) {
    if (!g_db || ip.empty()) return;
    int64_t now = (int64_t)time(nullptr);
    sqlite3_stmt* st = nullptr;
    const char* sql =
        "INSERT INTO ip_request_stats(ip, request_count, auth_ok_count, auth_deny_count, last_seen_ts) "
        "VALUES(?,1,?,?,?) "
        "ON CONFLICT(ip) DO UPDATE SET "
        " request_count=ip_request_stats.request_count+1, "
        " auth_ok_count=ip_request_stats.auth_ok_count+?, "
        " auth_deny_count=ip_request_stats.auth_deny_count+?, "
        " last_seen_ts=excluded.last_seen_ts;";
    int ok = auth_ok ? 1 : 0;
    int den = auth_deny ? 1 : 0;
    if (sqlite3_prepare_v2(g_db, sql, -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, ip.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 2, ok);
        sqlite3_bind_int(st, 3, den);
        sqlite3_bind_int64(st, 4, now);
        sqlite3_bind_int(st, 5, ok);
        sqlite3_bind_int(st, 6, den);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
    // Log counters
    sqlite3_stmt* q = nullptr;
    if (sqlite3_prepare_v2(g_db,
            "SELECT request_count, auth_ok_count, auth_deny_count FROM ip_request_stats WHERE ip=?;",
            -1, &q, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(q, 1, ip.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(q) == SQLITE_ROW) {
            std::cout << "[IP-STATS] " << ip
                      << " requests=" << sqlite3_column_int(q, 0)
                      << " ok=" << sqlite3_column_int(q, 1)
                      << " deny=" << sqlite3_column_int(q, 2) << "\n";
        }
        sqlite3_finalize(q);
    }
}

static bool global_license_revoked() {
    std::lock_guard<std::mutex> lock(g_mtx);
    return g_lic.revoked;
}
bool authenticated = false;
std::shared_ptr<const ProductPackage> selected_release;


void handle_connection(int cli_fd, std::string client_ip, EVP_PKEY* server_master_priv) {
    // All mutable protocol state below belongs to this TCP connection only.
    bool owns_active_slot = false;
    bool authenticated = false;
    bool session_key_ready = false;
    std::shared_ptr<const ProductPackage> selected_release;
    uint8_t session_aead_key[32] = {};
    SessionRecord pending_session{};
    std::unordered_set<std::string> consumed_challenges_hex;
    std::string client_fp_key;
    std::vector<uint8_t> authenticated_client_pub_der;
    auto set_connection_recv_timeout_ms = [&](uint64_t timeout_ms) {
                timeval tv{};
                tv.tv_sec = static_cast<time_t>(timeout_ms / 1000ULL);
                tv.tv_usec = static_cast<suseconds_t>((timeout_ms % 1000ULL) * 1000ULL);
                (void)setsockopt(cli_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            };
    bool heartbeat_active = false;
    bool heartbeat_policy_initialized = false;
    uint32_t heartbeat_interval_ms = HB_EXPECTED_INTERVAL_MS;
    uint32_t heartbeat_max_consecutive_failures = 5;
    uint64_t heartbeat_expected_sequence = 0;
    uint8_t heartbeat_expected_challenge[32] = {};
    bool heartbeat_received_first_tick = false;

    auto release_active_slot = [&]() {
        if (!owns_active_slot) return;
        std::lock_guard<std::mutex> lock(g_mtx);
        if (g_active_sessions > 0) --g_active_sessions;
        owns_active_slot = false;
        std::cout << "[*] Client [" << client_ip << "] released active slot; active="
                  << g_active_sessions << "/" << MAX_SESSIONS << "\n";
    };

    auto reserve_active_slot = [&]() -> bool {
        std::lock_guard<std::mutex> lock(g_mtx);
        if (g_lic.revoked || g_active_sessions >= MAX_SESSIONS) return false;
        ++g_active_sessions;
        owns_active_slot = true;
        std::cout << "[*] Active sessions=" << g_active_sessions << "/" << MAX_SESSIONS << "\n";
        return true;
    };

    while (true) {
        uint8_t msg_type = 0;
        if (!recv_all(cli_fd, &msg_type, 1)) break;

        if (msg_type == MSG_KEY_EXCH_REQ) {
            uint8_t client_eph[32] = {};
            uint8_t server_eph[32] = {};
            EVP_PKEY* srv_priv = nullptr;
            uint8_t status = 1;
            if (recv_all(cli_fd, client_eph, sizeof(client_eph)) &&
                x25519_keygen(server_eph, &srv_priv)) {
                uint8_t info[16] = {};
                if (x25519_derive(srv_priv, client_eph, info, sizeof(info), session_aead_key)) {
                    session_key_ready = true;
                    status = 0;
                }
            }
            if (srv_priv) EVP_PKEY_free(srv_priv);
            const uint8_t response = MSG_KEY_EXCH_RESP;
            if (!send_all(cli_fd, &response, 1) || !send_all(cli_fd, &status, 1)) break;
            if (status == 0) {
                if (!send_all(cli_fd, server_eph, sizeof(server_eph))) break;
                std::cout << "[*] ECDH session key established with [" << client_ip << "]\n";
            } else {
                break;
            }
        }
        else if (msg_type == MSG_PROD_SLCT_REQ) {
            // Exact client wire format: type, u16 product_len, product,
            // u16 variant_len, variant, u16 version_len, version.
            if (!session_key_ready || selected_release) {
                const uint8_t response = MSG_PROD_SLCT_RESP;
                const uint8_t status = 2;
                send_all(cli_fd, &response, 1);
                send_all(cli_fd, &status, 1);
                break;
            }

            uint16_t net_len = 0;
            if (!recv_all(cli_fd, &net_len, 2)) break;
            const uint16_t product_len = ntohs(net_len);
            if (product_len == 0 || product_len > 64) break;
            std::string requested_product(product_len, '\0');
            if (!recv_all(cli_fd, requested_product.data(), product_len)) break;

            if (!recv_all(cli_fd, &net_len, 2)) break;
            const uint16_t variant_len = ntohs(net_len);
            if (variant_len > 64) break;
            std::string requested_variant(variant_len, '\0');
            if (!recv_all(cli_fd, requested_variant.data(), variant_len)) break;

            if (!recv_all(cli_fd, &net_len, 2)) break;
            const uint16_t version_len = ntohs(net_len);
            if (version_len == 0 || version_len > 32) break;
            std::string requested_version(version_len, '\0');
            if (!recv_all(cli_fd, requested_version.data(), version_len)) break;

            const auto it = g_catalog.find(ReleaseKey{
                requested_product, requested_variant, requested_version});
            const bool found = it != g_catalog.end();
            const uint8_t response = MSG_PROD_SLCT_RESP;
            const uint8_t status = found ? 0 : 1;
            if (!send_all(cli_fd, &response, 1) || !send_all(cli_fd, &status, 1)) break;
            if (!found) {
                std::cout << "[CATALOG] Rejected unavailable release "
                          << requested_product << "/" << (requested_variant.empty() ? "-" : requested_variant)
                          << "/" << requested_version
                          << " requested by " << client_ip << "\n";
                break;
            }
            selected_release = it->second;
            std::cout << "[+] Selected release " << requested_product << "/"
                      << (requested_variant.empty() ? "-" : requested_variant)
                      << "/" << requested_version
                      << " for [" << client_ip << "]\n";
        }
        else if (msg_type == MSG_CHALLENGE_REQ) {
            const uint8_t response = MSG_CHALLENGE_RESP;
            uint8_t status = 0;
            if (!selected_release) status = 12;
            else if (global_license_revoked()) status = 4;
            if (status != 0) {
                send_all(cli_fd, &response, 1);
                send_all(cli_fd, &status, 1);
                break;
            }
            if (RAND_bytes(pending_session.session_id, sizeof(pending_session.session_id)) != 1 ||
                RAND_bytes(pending_session.server_challenge, sizeof(pending_session.server_challenge)) != 1) {
                break;
            }
            pending_session.expires_at = time(nullptr) + 15;
            pending_session.challenge_consumed = false;
            pending_session.issued_steady_ms = steady_ms_now();
            status = 0;
            if (!send_all(cli_fd, &response, 1) || !send_all(cli_fd, &status, 1) ||
                !send_all(cli_fd, pending_session.session_id, 16) ||
                !send_all(cli_fd, pending_session.server_challenge, 32)) break;
            pending_session.issued_steady_ms = steady_ms_now();
            std::cout << "[STAGE 1] Issued challenge to [" << client_ip << "] for "
                      << selected_release->product_name << "/"
                      << (selected_release->variant.empty() ? "-" : selected_release->variant) << "\n";
        }
        else if (msg_type == MSG_AUTH_EXEC_REQ) {
            const uint8_t response = MSG_AUTH_EXEC_RESP;
            if (!selected_release || !session_key_ready || authenticated) {
                const uint8_t status = 12;
                send_all(cli_fd, &response, 1);
                send_all(cli_fd, &status, 1);
                break;
            }

            uint16_t net_code_len = 0;
            if (!recv_all(cli_fd, &net_code_len, 2)) break;
            const uint16_t code_len = ntohs(net_code_len);
            if (code_len == 0 || code_len > 128) break;
            std::string recv_code(code_len, '\0');
            uint8_t recv_sid[16], recv_chal[32], fp_iv[12], fp_tag[16];
            uint32_t net_enc_fp_len = 0;
            uint16_t net_pub_len = 0, net_sig_len = 0;
            if (!recv_all(cli_fd, recv_code.data(), code_len) ||
                !recv_all(cli_fd, recv_sid, 16) ||
                !recv_all(cli_fd, recv_chal, 32) ||
                !recv_all(cli_fd, fp_iv, 12) ||
                !recv_all(cli_fd, fp_tag, 16) ||
                !recv_all(cli_fd, &net_enc_fp_len, 4)) break;

            const uint32_t enc_fp_len = ntohl(net_enc_fp_len);
            if (enc_fp_len < 40 || enc_fp_len > 65536) break;
            std::vector<uint8_t> enc_fp_packet(enc_fp_len);
            if (!recv_all(cli_fd, enc_fp_packet.data(), enc_fp_len) ||
                !recv_all(cli_fd, &net_pub_len, 2)) break;
            const uint16_t pub_len = ntohs(net_pub_len);
            if (pub_len < 64 || pub_len > 4096) break;
            std::vector<uint8_t> token_pub_der(pub_len);
            if (!recv_all(cli_fd, token_pub_der.data(), pub_len) ||
                !recv_all(cli_fd, &net_sig_len, 2)) break;
            const uint16_t sig_len = ntohs(net_sig_len);
            if (sig_len < 8 || sig_len > 1024) break;
            std::vector<uint8_t> token_sig(sig_len);
            if (!recv_all(cli_fd, token_sig.data(), sig_len)) break;
            uint8_t client_eph_pub[32] = {};
            if (!recv_all(cli_fd, client_eph_pub, sizeof(client_eph_pub))) break;
            (void)client_eph_pub; // ECDH transport key was already negotiated in KEY_EXCH.

            const int64_t auth_rt_ms = pending_session.issued_steady_ms > 0
                ? steady_ms_now() - pending_session.issued_steady_ms : 0;
            std::cout << "[TIMER] AUTH response time (server-measured)=" << auth_rt_ms
                      << " ms (max=" << TOKEN_RESPONSE_MAX_MS << ") from [" << client_ip << "]\n";
            if (auth_rt_ms > static_cast<int64_t>(TOKEN_RESPONSE_MAX_MS)) {
                const int hints = db_add_latency_hint(client_ip, static_cast<uint32_t>(auth_rt_ms));
                std::cout << "[HINT] Slow AUTH response from [" << client_ip << "] hints="
                          << hints << "/" << TOKEN_HINT_STRIKES_MAX << "\n";
                if (hints >= TOKEN_HINT_STRIKES_MAX) {
                    const uint8_t status = 11;
                    send_all(cli_fd, &response, 1);
                    send_all(cli_fd, &status, 1);
                    break;
                }
            } else {
                db_decay_latency_hint(client_ip);
            }

            std::vector<uint8_t> plain_fp_packet;
            if (!aead_decrypt(session_aead_key, fp_iv, fp_tag, enc_fp_packet, plain_fp_packet) ||
                plain_fp_packet.size() <= 32) {
                const uint8_t status = 6;
                send_all(cli_fd, &response, 1);
                send_all(cli_fd, &status, 1);
                break;
            }
            const size_t static_len = plain_fp_packet.size() - 32;
            const std::string static_fp_str(
                reinterpret_cast<const char*>(plain_fp_packet.data()), static_len);
            uint8_t dynamic_data_hash[32];
            memcpy(dynamic_data_hash, plain_fp_packet.data() + static_len, 32);

            StaticFingerprint parsed_static_fp;
            if (!parse_static_fingerprint(static_fp_str, parsed_static_fp)) {
                const uint8_t status = 7;
                send_all(cli_fd, &response, 1);
                send_all(cli_fd, &status, 1);
                break;
            }

            const std::string chal_hex = bytes_to_hex(recv_chal, 32);
            if (pending_session.challenge_consumed ||
                consumed_challenges_hex.count(chal_hex) != 0 ||
                memcmp(recv_sid, pending_session.session_id, 16) != 0 ||
                memcmp(recv_chal, pending_session.server_challenge, 32) != 0 ||
                time(nullptr) > pending_session.expires_at) {
                const uint8_t status = 8;
                send_all(cli_fd, &response, 1);
                send_all(cli_fd, &status, 1);
                break;
            }

            std::vector<uint8_t> signed_payload;
            signed_payload.insert(signed_payload.end(), recv_sid, recv_sid + 16);
            signed_payload.insert(signed_payload.end(), recv_chal, recv_chal + 32);
            signed_payload.insert(signed_payload.end(), plain_fp_packet.begin(), plain_fp_packet.end());
            if (!verify_token_sig(token_pub_der, signed_payload, token_sig)) {
                const uint8_t status = 5;
                send_all(cli_fd, &response, 1);
                send_all(cli_fd, &status, 1);
                break;
            }

            // Consume the challenge only after signature verification succeeds.
            pending_session.challenge_consumed = true;
            consumed_challenges_hex.insert(chal_hex);

            if (global_license_revoked()) {
                db_touch_ip_request(client_ip, false, true);
                const uint8_t status = 4;
                send_all(cli_fd, &response, 1);
                send_all(cli_fd, &status, 1);
                break;
            }
            if (recv_code != g_lic.activation_code) {
                db_touch_ip_request(client_ip, false, true);
                const uint8_t status = 2;
                send_all(cli_fd, &response, 1);
                send_all(cli_fd, &status, 1);
                break;
            }
            if (!g_lic.allowed_ip.empty() && g_lic.allowed_ip != client_ip) {
                db_touch_ip_request(client_ip, false, true);
                const uint8_t status = 1;
                send_all(cli_fd, &response, 1);
                send_all(cli_fd, &status, 1);
                break;
            }

            const ClientAuthResult client_result = db_authorize_client(
                parsed_static_fp, client_ip, MAX_CLIENTS, client_fp_key);
            if (client_result == ClientAuthResult::ClientLimit) {
                db_touch_ip_request(client_ip, false, true);
                const uint8_t status = 10;
                send_all(cli_fd, &response, 1);
                send_all(cli_fd, &status, 1);
                std::cout << "[AUTH] Enrollment limit reached for " << client_ip << "\n";
                break;
            }
            if (client_result == ClientAuthResult::RevokedClient) {
                db_touch_ip_request(client_ip, false, true);
                const uint8_t status = 9; // this fingerprint is individually revoked
                send_all(cli_fd, &response, 1);
                send_all(cli_fd, &status, 1);
                break;
            }
            if (client_result == ClientAuthResult::DatabaseError) {
                db_touch_ip_request(client_ip, false, true);
                const uint8_t status = 13;
                send_all(cli_fd, &response, 1);
                send_all(cli_fd, &status, 1);
                std::cerr << "[-] Database enrollment transaction failed for " << client_ip << "\n";
                break;
            }

            if (!reserve_active_slot()) {
                db_touch_ip_request(client_ip, false, true);
                const uint8_t status = global_license_revoked() ? 4 : 3;
                send_all(cli_fd, &response, 1);
                send_all(cli_fd, &status, 1);
                break;
            }

            authenticated = true;
            authenticated_client_pub_der = token_pub_der;
            {
                // Preserve the legacy license_state audit snapshot without using
                // it as the source of per-connection session state. Keep the
                // update and DB write under the same state lock so two AUTH
                // handlers cannot persist a mixed/stale snapshot.
                std::lock_guard<std::mutex> state_lock(g_mtx);
                g_lic.enrolled = true;
                g_lic.activation_code_used = true;
                g_lic.registered_static_fp = parsed_static_fp;
                // Do NOT store token_pub_der globally: it is ephemeral and scoped
                // to this connection.
                if (!save_license_state_locked())
                    std::cerr << "[!] Warning: could not update legacy license_state snapshot\n";
            }
            db_touch_ip_request(client_ip, true, false);
            if (!selected_release->main_binary || selected_release->main_binary->empty()) {
                std::cerr << "[-] Selected release has no cached main binary.\n";
                break;
            }
            std::cout << "[+] AUTH accepted for [" << client_ip << "] fp="
                      << client_fp_key.substr(0, std::min<size_t>(48, client_fp_key.size()))
                      << " release=" << selected_release->product_name << "/"
                      << (selected_release->variant.empty() ? "-" : selected_release->variant) << "/"
                      << selected_release->version
                      << " main-bytes=" << selected_release->main_binary->size() << "\n";

            const std::vector<uint8_t>& raw_product = *selected_release->main_binary;
            uint8_t aes_key[32] = {}, aes_iv[12] = {}, aes_tag[16] = {};
            if (RAND_bytes(aes_key, sizeof(aes_key)) != 1 || RAND_bytes(aes_iv, sizeof(aes_iv)) != 1) {
                OPENSSL_cleanse(aes_key, sizeof(aes_key));
                break;
            }

            EVP_CIPHER_CTX* gcm_ctx = EVP_CIPHER_CTX_new();
            if (!gcm_ctx) {
                OPENSSL_cleanse(aes_key, sizeof(aes_key));
                break;
            }
            std::vector<uint8_t> enc_product(raw_product.size() + 16);
            int l1 = 0, l2 = 0;
            bool enc_ok = EVP_EncryptInit_ex(gcm_ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
                EVP_CIPHER_CTX_ctrl(gcm_ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
                EVP_EncryptInit_ex(gcm_ctx, nullptr, nullptr, aes_key, aes_iv) == 1 &&
                EVP_EncryptUpdate(gcm_ctx, enc_product.data(), &l1, raw_product.data(), static_cast<int>(raw_product.size())) == 1 &&
                EVP_EncryptFinal_ex(gcm_ctx, enc_product.data() + l1, &l2) == 1 &&
                EVP_CIPHER_CTX_ctrl(gcm_ctx, EVP_CTRL_GCM_GET_TAG, 16, aes_tag) == 1;
            EVP_CIPHER_CTX_free(gcm_ctx);
            if (!enc_ok) {
                OPENSSL_cleanse(aes_key, sizeof(aes_key));
                break;
            }
            enc_product.resize(static_cast<size_t>(l1 + l2));

            uint8_t key_wrap_iv[12] = {}, key_wrap_tag[16] = {};
            std::vector<uint8_t> aes_key_vec(aes_key, aes_key + 32);
            std::vector<uint8_t> wrapped_aes_key;
            bool used_rsa_wrap = rsa_oaep_encrypt_spki(token_pub_der, aes_key, 32, wrapped_aes_key);
            if (!used_rsa_wrap && g_use_rsa_unwrap && g_product_unwrap_pub) {
                used_rsa_wrap = rsa_pkcs1_encrypt(g_product_unwrap_pub, aes_key, 32, wrapped_aes_key);
            }
            if (!used_rsa_wrap && !aead_encrypt(session_aead_key, aes_key_vec,
                                                 key_wrap_iv, key_wrap_tag, wrapped_aes_key)) {
                OPENSSL_cleanse(aes_key, sizeof(aes_key));
                OPENSSL_cleanse(aes_key_vec.data(), aes_key_vec.size());
                break;
            }
            OPENSSL_cleanse(aes_key, sizeof(aes_key));
            OPENSSL_cleanse(aes_key_vec.data(), aes_key_vec.size());

            uint8_t package_hash[32] = {};
            EVP_MD_CTX* pctx = EVP_MD_CTX_new();
            unsigned int package_hash_len = 0;
            const bool hash_ok = pctx &&
                EVP_DigestInit_ex(pctx, EVP_sha256(), nullptr) == 1 &&
                EVP_DigestUpdate(pctx, wrapped_aes_key.data(), wrapped_aes_key.size()) == 1 &&
                EVP_DigestUpdate(pctx, aes_iv, 12) == 1 &&
                EVP_DigestUpdate(pctx, enc_product.data(), enc_product.size()) == 1 &&
                EVP_DigestUpdate(pctx, aes_tag, 16) == 1 &&
                EVP_DigestFinal_ex(pctx, package_hash, &package_hash_len) == 1 && package_hash_len == 32;
            if (pctx) EVP_MD_CTX_free(pctx);
            if (!hash_ok) break;

            std::vector<uint8_t> srv_sign_blob;
            srv_sign_blob.insert(srv_sign_blob.end(), recv_sid, recv_sid + 16);
            srv_sign_blob.insert(srv_sign_blob.end(), recv_chal, recv_chal + 32);
            srv_sign_blob.insert(srv_sign_blob.end(), dynamic_data_hash, dynamic_data_hash + 32);
            srv_sign_blob.insert(srv_sign_blob.end(), package_hash, package_hash + 32);
            const uint8_t server_eph_pub[32] = {};
            srv_sign_blob.insert(srv_sign_blob.end(), server_eph_pub, server_eph_pub + 32);
            srv_sign_blob.insert(srv_sign_blob.end(), key_wrap_iv, key_wrap_iv + 12);
            srv_sign_blob.insert(srv_sign_blob.end(), key_wrap_tag, key_wrap_tag + 16);
            const uint32_t be_wrap = htonl(static_cast<uint32_t>(wrapped_aes_key.size()));
            srv_sign_blob.insert(srv_sign_blob.end(), reinterpret_cast<const uint8_t*>(&be_wrap), reinterpret_cast<const uint8_t*>(&be_wrap) + 4);
            srv_sign_blob.insert(srv_sign_blob.end(), wrapped_aes_key.begin(), wrapped_aes_key.end());
            srv_sign_blob.insert(srv_sign_blob.end(), aes_iv, aes_iv + 12);
            srv_sign_blob.insert(srv_sign_blob.end(), aes_tag, aes_tag + 16);
            srv_sign_blob.insert(srv_sign_blob.end(), enc_product.begin(), enc_product.end());
            const auto srv_sig = sign_with_server_master(server_master_priv, srv_sign_blob);
            if (srv_sig.empty()) break;

            const uint8_t status = 0;
            const uint16_t net_srv_sig_len = htons(static_cast<uint16_t>(srv_sig.size()));
            const uint32_t net_bin_len = htonl(static_cast<uint32_t>(enc_product.size()));
            const uint32_t net_wrap_len = htonl(static_cast<uint32_t>(wrapped_aes_key.size()));
            bool sent = send_all(cli_fd, &response, 1) && send_all(cli_fd, &status, 1) &&
                send_all(cli_fd, dynamic_data_hash, 32) &&
                send_all(cli_fd, server_eph_pub, 32) &&
                send_all(cli_fd, key_wrap_iv, 12) && send_all(cli_fd, key_wrap_tag, 16) &&
                send_all(cli_fd, &net_wrap_len, 4) && send_all(cli_fd, wrapped_aes_key.data(), wrapped_aes_key.size()) &&
                send_all(cli_fd, aes_iv, 12) && send_all(cli_fd, aes_tag, 16) &&
                send_all(cli_fd, &net_srv_sig_len, 2) && send_all(cli_fd, srv_sig.data(), srv_sig.size()) &&
                send_all(cli_fd, &net_bin_len, 4) && send_all(cli_fd, enc_product.data(), enc_product.size());
            if (!sent) break;

            // An authenticated connection may remain idle while the product starts.
            // Use TCP keepalive for dead-peer detection; when the Server heartbeat
            // service is available, a bounded pre-policy timeout is armed below.
            {
                timeval no_timeout{0, 0};
                setsockopt(cli_fd, SOL_SOCKET, SO_RCVTIMEO, &no_timeout, sizeof(no_timeout));
                int ka = 1, idle = 60, intvl = 15, cnt = 4;
                setsockopt(cli_fd, SOL_SOCKET, SO_KEEPALIVE, &ka, sizeof(ka));
                setsockopt(cli_fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
                setsockopt(cli_fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
                setsockopt(cli_fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
            }
            // Before the Loader sends its Client-local heartbeat settings, give it a
            // bounded window to finish dependency retrieval and submit MSG_HB_POLICY_REQ.
            // No per-release heartbeat metadata is read from dependency_template.json.
            if (HEARTBEAT_MODE) {
                const uint64_t pre_policy_lease_ms =
                    static_cast<uint64_t>(HB_SERVER_STARTUP_GRACE_MS) +
                    HB_SERVER_PRE_POLICY_GRACE_MS;
                set_connection_recv_timeout_ms(pre_policy_lease_ms);
            }
        }
        else if (msg_type == MSG_DEP_REQ) {
            if (!authenticated || !owns_active_slot || !selected_release) {
                const uint8_t response = MSG_DEP_RESP;
                const uint8_t status = 4;
                send_all(cli_fd, &response, 1);
                send_all(cli_fd, &status, 1);
                break;
            }

            uint16_t net_count = 0;
            if (!recv_all(cli_fd, &net_count, 2)) break;
            const uint16_t count = ntohs(net_count);
            std::cout << "[DEP-DIAG] request from [" << client_ip << "] for " << count << " file(s)\n";
            if (count > 64) { std::cerr << "[DEP-DIAG] count > 64, dropping\n"; break; }

            struct FileItem {
                std::string name;
                std::shared_ptr<const std::vector<uint8_t>> data;
            };
            std::vector<FileItem> requested_files;
            requested_files.reserve(count);
            bool all_found = true;
            for (uint16_t i = 0; i < count; ++i) {
                uint16_t net_nlen = 0;
                if (!recv_all(cli_fd, &net_nlen, 2)) { all_found = false; break; }
                const uint16_t nlen = ntohs(net_nlen);
                if (nlen == 0 || nlen > 256) { std::cerr << "[DEP-DIAG] bad name length " << nlen << "\n"; all_found = false; break; }
                std::string logical_name(nlen, '\0');
                if (!recv_all(cli_fd, logical_name.data(), nlen)) { all_found = false; break; }
                std::cout << "[DEP-DIAG]   wants '" << logical_name << "'\n";
                const auto it = selected_release->files.find(logical_name);
                if (it == selected_release->files.end() || !it->second) {
                    all_found = false;
                    std::cerr << "[DEP] Undeclared/unavailable logical file '" << logical_name
                              << "' for " << selected_release->product_name << "/"
                              << (selected_release->variant.empty() ? "-" : selected_release->variant)
                              << "/" << selected_release->version << "\n";
                } else {
                    requested_files.push_back({logical_name, it->second});
                }
            }
            if (requested_files.size() != count) all_found = false;

            struct PreparedFile {
                std::string name;
                uint8_t iv[12]{};
                uint8_t tag[16]{};
                std::vector<uint8_t> enc;
                uint8_t hash[32]{};
                std::vector<uint8_t> signature;
            };
            std::vector<PreparedFile> prepared;
            if (all_found) {
                prepared.reserve(requested_files.size());
                for (auto& item : requested_files) {
                    PreparedFile p;
                    p.name = item.name;
                    if (!item.data || !aead_encrypt(session_aead_key, *item.data, p.iv, p.tag, p.enc)) {
                        all_found = false;
                        break;
                    }
                    EVP_MD_CTX* md = EVP_MD_CTX_new();
                    unsigned int hlen = 0;
                    const bool digest_ok = md &&
                        EVP_DigestInit_ex(md, EVP_sha256(), nullptr) == 1 &&
                        EVP_DigestUpdate(md, p.name.data(), p.name.size()) == 1 &&
                        EVP_DigestUpdate(md, item.data->data(), item.data->size()) == 1 &&
                        EVP_DigestFinal_ex(md, p.hash, &hlen) == 1 && hlen == 32;
                    if (md) EVP_MD_CTX_free(md);
                    if (!digest_ok) { all_found = false; break; }
                    const std::vector<uint8_t> signed_hash(p.hash, p.hash + 32);
                    p.signature = sign_with_server_master(server_master_priv, signed_hash);
                    if (p.signature.empty() || p.signature.size() > 1024) { all_found = false; break; }
                    prepared.push_back(std::move(p));
                }
            }

            std::cout << "[DEP-DIAG] prepared " << prepared.size() << "/" << count
                      << " file(s), all_found=" << all_found << "\n";
            const uint8_t response = MSG_DEP_RESP;
            const uint8_t status = all_found ? 0 : 1;
            const uint16_t net_out_count = htons(static_cast<uint16_t>(all_found ? prepared.size() : 0));
            if (!send_all(cli_fd, &response, 1) || !send_all(cli_fd, &status, 1) ||
                !send_all(cli_fd, &net_out_count, 2)) break;
            if (!all_found) continue;

            for (const auto& p : prepared) {
                const uint16_t net_nlen = htons(static_cast<uint16_t>(p.name.size()));
                const uint32_t net_elen = htonl(static_cast<uint32_t>(p.enc.size()));
                const uint16_t net_sig_len = htons(static_cast<uint16_t>(p.signature.size()));
                if (!send_all(cli_fd, &net_nlen, 2) || !send_all(cli_fd, p.name.data(), p.name.size()) ||
                    !send_all(cli_fd, p.iv, 12) || !send_all(cli_fd, p.tag, 16) ||
                    !send_all(cli_fd, &net_elen, 4) || !send_all(cli_fd, p.enc.data(), p.enc.size()) ||
                    !send_all(cli_fd, p.hash, 32) || !send_all(cli_fd, &net_sig_len, 2) ||
                    !send_all(cli_fd, p.signature.data(), p.signature.size())) {
                    std::cerr << "[DEP-DIAG] send failed for '" << p.name << "' (" << p.enc.size()
                              << " bytes): errno=" << errno << " " << strerror(errno) << "\n";
                    all_found = false;
                    break;
                }
                std::cout << "[DEP] Sent logical path '" << p.name << "' (" << p.enc.size()
                          << " encrypted bytes) to [" << client_ip << "]\n";
            }
            if (!all_found) break;
        }
        else if (msg_type == MSG_HB_POLICY_REQ) {
            const uint8_t response = MSG_HB_POLICY_RESP;
            if (!authenticated || !owns_active_slot || !selected_release || heartbeat_policy_initialized) {
                const uint8_t status = 4;
                if (!send_all(cli_fd, &response, 1) || !send_all(cli_fd, &status, 1)) break;
                break;
            }

            // Heartbeat configuration belongs to the Client-local product config.
            // The Loader sends its enabled flag and tuning values in this request;
            // the Server applies its global --heartbeat-mode gate and signs the
            // effective session policy back to the Loader.
            uint8_t client_requested_enabled = 0;
            uint32_t net_client_interval = 0;
            uint32_t net_client_max_failures = 0;
            if (!recv_all(cli_fd, &client_requested_enabled, 1) ||
                !recv_all(cli_fd, &net_client_interval, sizeof(net_client_interval)) ||
                !recv_all(cli_fd, &net_client_max_failures, sizeof(net_client_max_failures))) {
                std::cerr << "[-] Truncated Client-local heartbeat settings from " << client_ip << "\n";
                break;
            }
            const uint32_t client_interval = ntohl(net_client_interval);
            const uint32_t client_max_failures = ntohl(net_client_max_failures);
            if (client_requested_enabled > 1 ||
                client_interval < 1000 || client_interval > 120000 ||
                client_max_failures < 1 || client_max_failures > 100) {
                std::cerr << "[-] Invalid Client-local heartbeat settings from " << client_ip << "\n";
                const uint8_t status = 4;
                if (!send_all(cli_fd, &response, 1) || !send_all(cli_fd, &status, 1)) break;
                break;
            }

            heartbeat_active = HEARTBEAT_MODE && (client_requested_enabled == 1);
            heartbeat_interval_ms = client_interval;
            heartbeat_max_consecutive_failures = client_max_failures;
            heartbeat_expected_sequence = 0;
            std::memset(heartbeat_expected_challenge, 0, sizeof(heartbeat_expected_challenge));
            if (heartbeat_active &&
                RAND_bytes(heartbeat_expected_challenge, sizeof(heartbeat_expected_challenge)) != 1) {
                std::cerr << "[-] RAND_bytes failed for initial heartbeat challenge.\n";
                break;
            }

            const uint8_t status = heartbeat_active ? 0 : 1;
            const uint32_t net_interval = htonl(heartbeat_interval_ms);
            const uint32_t net_max_failures = htonl(heartbeat_max_consecutive_failures);
            const uint64_t net_sequence = to_be64(heartbeat_expected_sequence);
            std::vector<uint8_t> policy_blob(pending_session.session_id,
                                             pending_session.session_id + 16);
            policy_blob.push_back(response);
            policy_blob.push_back(status);
            policy_blob.insert(policy_blob.end(),
                               reinterpret_cast<const uint8_t*>(&net_interval),
                               reinterpret_cast<const uint8_t*>(&net_interval) + sizeof(net_interval));
            policy_blob.insert(policy_blob.end(),
                               reinterpret_cast<const uint8_t*>(&net_max_failures),
                               reinterpret_cast<const uint8_t*>(&net_max_failures) + sizeof(net_max_failures));
            policy_blob.insert(policy_blob.end(),
                               reinterpret_cast<const uint8_t*>(&net_sequence),
                               reinterpret_cast<const uint8_t*>(&net_sequence) + sizeof(net_sequence));
            policy_blob.insert(policy_blob.end(), heartbeat_expected_challenge,
                               heartbeat_expected_challenge + sizeof(heartbeat_expected_challenge));
            const auto policy_signature = sign_with_server_master(server_master_priv, policy_blob);
            if (policy_signature.size() < 8 || policy_signature.size() > 1024) break;
            const uint16_t net_signature_length = htons(static_cast<uint16_t>(policy_signature.size()));
            if (!send_all(cli_fd, &response, 1) || !send_all(cli_fd, &status, 1) ||
                !send_all(cli_fd, &net_interval, sizeof(net_interval)) ||
                !send_all(cli_fd, &net_max_failures, sizeof(net_max_failures)) ||
                !send_all(cli_fd, &net_sequence, sizeof(net_sequence)) ||
                !send_all(cli_fd, heartbeat_expected_challenge, sizeof(heartbeat_expected_challenge)) ||
                !send_all(cli_fd, &net_signature_length, sizeof(net_signature_length)) ||
                !send_all(cli_fd, policy_signature.data(), policy_signature.size())) break;

            heartbeat_policy_initialized = true;
            if (heartbeat_active) {
                const uint64_t startup_lease_ms =
                    (static_cast<uint64_t>(heartbeat_interval_ms) + HB_SERVER_IO_TIMEOUT_MS) *
                    heartbeat_max_consecutive_failures + heartbeat_interval_ms + HB_SERVER_STARTUP_GRACE_MS;
                set_connection_recv_timeout_ms(startup_lease_ms);
                std::cout << "[HB] Enabled for " << client_ip << " interval="
                          << heartbeat_interval_ms << "ms max_failures="
                          << heartbeat_max_consecutive_failures << "\n";
            } else {
                const timeval no_timeout{};
                (void)setsockopt(cli_fd, SOL_SOCKET, SO_RCVTIMEO, &no_timeout, sizeof(no_timeout));
                std::cout << "[HB] Disabled for " << client_ip << " (signed policy response)\n";
            }
        }
        else if (msg_type == MSG_HB_TICK_REQ) {
            const uint8_t response = MSG_HB_TICK_RESP;
            if (!authenticated || !owns_active_slot || !selected_release ||
                !heartbeat_policy_initialized || !heartbeat_active ||
                authenticated_client_pub_der.empty()) {
                const uint8_t status = 4;
                (void)send_all(cli_fd, &response, 1);
                (void)send_all(cli_fd, &status, 1);
                break;
            }

            uint8_t received_session_id[16]{};
            uint64_t net_sequence = 0;
            uint8_t received_challenge[32]{};
            uint16_t net_signature_length = 0;
            if (!recv_all(cli_fd, received_session_id, sizeof(received_session_id)) ||
                !recv_all(cli_fd, &net_sequence, sizeof(net_sequence)) ||
                !recv_all(cli_fd, received_challenge, sizeof(received_challenge)) ||
                !recv_all(cli_fd, &net_signature_length, sizeof(net_signature_length))) break;
            const uint16_t signature_length = ntohs(net_signature_length);
            if (signature_length < 8 || signature_length > 1024) break;
            std::vector<uint8_t> client_signature(signature_length);
            if (!recv_all(cli_fd, client_signature.data(), client_signature.size())) break;

            const uint64_t sequence = from_be64(net_sequence);
            const bool session_ok =
                CRYPTO_memcmp(received_session_id, pending_session.session_id, sizeof(received_session_id)) == 0;
            const bool sequence_ok = sequence == heartbeat_expected_sequence;
            const bool challenge_ok =
                CRYPTO_memcmp(received_challenge, heartbeat_expected_challenge,
                              sizeof(received_challenge)) == 0;
            std::vector<uint8_t> signed_request(received_session_id,
                                                received_session_id + sizeof(received_session_id));
            signed_request.insert(signed_request.end(),
                                  reinterpret_cast<const uint8_t*>(&net_sequence),
                                  reinterpret_cast<const uint8_t*>(&net_sequence) + sizeof(net_sequence));
            signed_request.insert(signed_request.end(), received_challenge,
                                  received_challenge + sizeof(received_challenge));
            const bool signature_ok = session_ok && sequence_ok && challenge_ok &&
                verify_token_sig(authenticated_client_pub_der, signed_request, client_signature);
            if (!signature_ok || heartbeat_expected_sequence == UINT64_MAX) {
                const uint8_t status = 5;
                (void)send_all(cli_fd, &response, 1);
                (void)send_all(cli_fd, &status, 1);
                std::cerr << "[SECURITY ALERT] Invalid/replayed heartbeat from " << client_ip << "\n";
                break;
            }

            const uint64_t next_sequence = heartbeat_expected_sequence + 1;
            const uint64_t next_net_sequence = to_be64(next_sequence);
            uint8_t next_challenge[32]{};
            if (RAND_bytes(next_challenge, sizeof(next_challenge)) != 1) break;
            std::vector<uint8_t> ack_blob(pending_session.session_id,
                                          pending_session.session_id + sizeof(pending_session.session_id));
            ack_blob.insert(ack_blob.end(),
                            reinterpret_cast<const uint8_t*>(&next_net_sequence),
                            reinterpret_cast<const uint8_t*>(&next_net_sequence) + sizeof(next_net_sequence));
            ack_blob.insert(ack_blob.end(), next_challenge, next_challenge + sizeof(next_challenge));
            const auto ack_signature = sign_with_server_master(server_master_priv, ack_blob);
            if (ack_signature.size() < 8 || ack_signature.size() > 1024) break;

            const uint8_t status = 0;
            const uint16_t net_ack_signature_length = htons(static_cast<uint16_t>(ack_signature.size()));
            if (!send_all(cli_fd, &response, 1) || !send_all(cli_fd, &status, 1) ||
                !send_all(cli_fd, &next_net_sequence, sizeof(next_net_sequence)) ||
                !send_all(cli_fd, next_challenge, sizeof(next_challenge)) ||
                !send_all(cli_fd, &net_ack_signature_length, sizeof(net_ack_signature_length)) ||
                !send_all(cli_fd, ack_signature.data(), ack_signature.size())) break;

            heartbeat_expected_sequence = next_sequence;
            std::memcpy(heartbeat_expected_challenge, next_challenge, sizeof(next_challenge));
            heartbeat_received_first_tick = true;
            const uint64_t steady_lease_ms =
                (static_cast<uint64_t>(heartbeat_interval_ms) + HB_SERVER_IO_TIMEOUT_MS) *
                heartbeat_max_consecutive_failures + heartbeat_interval_ms + HB_SERVER_IO_TIMEOUT_MS;
            set_connection_recv_timeout_ms(steady_lease_ms);
        }
        else if (msg_type == MSG_SECURITY_EVENT) {
            uint16_t net_code = 0;
            uint32_t net_detail = 0;
            if (!recv_all(cli_fd, &net_code, 2) || !recv_all(cli_fd, &net_detail, 4)) break;
            const uint16_t code = ntohs(net_code);
            const uint32_t detail = ntohl(net_detail);
            const char* name = code == 1 ? "TOKEN_SIGN_LATENCY_EXCEEDED" : "UNKNOWN";
            std::cout << "[SECURITY EVENT] from [" << client_ip << "] code=" << code
                      << " (" << name << ") detail_ms=" << detail << "\n";
            release_active_slot();
            break;
        }
        else {
            break;
        }
    }

    release_active_slot();
    OPENSSL_cleanse(session_aead_key, sizeof(session_aead_key));
    close(cli_fd);
}

// ---- Thread pool + simple per-IP rate limiter ----
class ThreadPool {
public:
    explicit ThreadPool(size_t n) {
        for (size_t i = 0; i < n; ++i) {
            workers.emplace_back([this] {
                while (true) {
                    std::function<void()> job;
                    {
                        std::unique_lock<std::mutex> lk(mu);
                        cv.wait(lk, [this] { return stop || !jobs.empty(); });
                        if (stop && jobs.empty()) return;
                        job = std::move(jobs.front());
                        jobs.pop();
                    }
                    job();
                }
            });
        }
    }
    ~ThreadPool() {
        {
            std::lock_guard<std::mutex> lk(mu);
            stop = true;
        }
        cv.notify_all();
        for (auto& t : workers) if (t.joinable()) t.join();
    }
    void submit(std::function<void()> fn) {
        {
            std::lock_guard<std::mutex> lk(mu);
            if (jobs.size() > 256) return; // drop under load
            jobs.push(std::move(fn));
        }
        cv.notify_one();
    }
private:
    std::vector<std::thread> workers;
    std::queue<std::function<void()>> jobs;
    std::mutex mu;
    std::condition_variable cv;
    bool stop = false;
};

class RateLimiter {
public:
    // max_events in window_sec
    bool allow(const std::string& ip, int max_events = 30, int window_sec = 60) {
        std::lock_guard<std::mutex> lk(mu);
        auto now = std::chrono::steady_clock::now();
        auto& q = hits[ip];
        while (!q.empty() &&
               std::chrono::duration_cast<std::chrono::seconds>(now - q.front()).count() >= window_sec)
            q.pop_front();
        if (static_cast<int>(q.size()) >= max_events) return false;
        q.push_back(now);
        return true;
    }
private:
    std::mutex mu;
    std::unordered_map<std::string, std::deque<std::chrono::steady_clock::time_point>> hits;
};

static RateLimiter g_rate_limiter;


// Read DT_SONAME from an ELF64 shared object (best-effort).
static std::string extract_dt_soname(const std::vector<uint8_t>& elf) {
    if (elf.size() < 64 || elf[0] != 0x7f || elf[1] != 'E' || elf[2] != 'L' || elf[3] != 'F')
        return {};
    if (elf[4] != 2) return {}; // ELFCLASS64
    auto u16 = [&](size_t o) -> uint16_t {
        return (uint16_t)elf[o] | ((uint16_t)elf[o+1] << 8);
    };
    auto u32 = [&](size_t o) -> uint32_t {
        return (uint32_t)elf[o] | ((uint32_t)elf[o+1] << 8) |
               ((uint32_t)elf[o+2] << 16) | ((uint32_t)elf[o+3] << 24);
    };
    auto u64 = [&](size_t o) -> uint64_t {
        return (uint64_t)u32(o) | ((uint64_t)u32(o+4) << 32);
    };
    uint64_t e_shoff = u64(40);
    uint16_t e_shentsize = u16(58);
    uint16_t e_shnum = u16(60);
    if (!e_shoff || !e_shentsize || !e_shnum) return {};
    auto sh_off = [&](uint16_t idx) { return e_shoff + (uint64_t)idx * e_shentsize; };
    if (sh_off(e_shnum) > elf.size()) return {};
    for (uint16_t i = 0; i < e_shnum; ++i) {
        uint64_t off = sh_off(i);
        if (off + 64 > elf.size()) continue;
        uint32_t sh_type = u32(off + 4);
        if (sh_type != 6) continue; // SHT_DYNAMIC
        uint64_t sh_offset = u64(off + 24);
        uint64_t sh_size = u64(off + 32);
        if (sh_offset + sh_size > elf.size()) continue;
        uint64_t dt_strtab_va = 0, dt_soname_idx = 0;
        bool have_soname = false;
        for (uint64_t p = 0; p + 16 <= sh_size; p += 16) {
            int64_t tag = (int64_t)u64(sh_offset + p);
            uint64_t val = u64(sh_offset + p + 8);
            if (tag == 0) break;
            if (tag == 5) dt_strtab_va = val;  // DT_STRTAB
            if (tag == 14) { dt_soname_idx = val; have_soname = true; } // DT_SONAME
        }
        if (!have_soname || !dt_strtab_va) continue;
        uint64_t e_phoff = u64(32);
        uint16_t e_phentsize = u16(54);
        uint16_t e_phnum = u16(56);
        uint64_t str_file = 0;
        bool mapped = false;
        for (uint16_t j = 0; j < e_phnum; ++j) {
            uint64_t po = e_phoff + (uint64_t)j * e_phentsize;
            if (po + 56 > elf.size()) break;
            if (u32(po) != 1) continue; // PT_LOAD
            uint64_t p_vaddr = u64(po + 16);
            uint64_t p_offset = u64(po + 8);
            uint64_t p_filesz = u64(po + 32);
            if (dt_strtab_va >= p_vaddr && dt_strtab_va < p_vaddr + p_filesz) {
                str_file = p_offset + (dt_strtab_va - p_vaddr);
                mapped = true;
                break;
            }
        }
        if (!mapped || str_file + dt_soname_idx >= elf.size()) continue;
        size_t start = (size_t)(str_file + dt_soname_idx);
        size_t end = start;
        while (end < elf.size() && elf[end] != 0) ++end;
        if (end > start)
            return std::string(reinterpret_cast<const char*>(&elf[start]), end - start);
    }
    return {};
}



int main(int argc, char* argv[]) {
    std::string products_dir;
    std::string client_pub_path, unwrap_pub_path;
    std::string allowed_ip_cli;
    bool allowed_ip_cli_set = false;
    bool clear_allowed_ip = false;
    std::string bind_ip = "0.0.0.0";
    uint16_t listen_port = 4444;
    std::string master_priv_cli;

    // By default every valid catalog release is enabled. Use --enable-variant
    // / --disable-variant to override individual product:variant pairs.
    std::map<std::string, bool> variant_overrides;
    if (const char* activation_env = std::getenv("LIC_ACTIVATION_CODE"))
        g_lic.activation_code = activation_env;

    auto need_value = [&](int& i, const std::string& option) -> std::string {
        if (i + 1 >= argc) {
            std::cerr << "[-] Missing value for " << option << "\n";
            std::exit(2);
        }
        return argv[++i];
    };


    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--products-dir") {
            products_dir = need_value(i, arg);
        } else if (arg == "--enable-variant" || arg == "--disable-variant") {
            const std::string value = need_value(i, arg);
            const size_t sep = value.find(':');
            if (sep == std::string::npos || sep == 0 || sep + 1 >= value.size()) {
                std::cerr << "[-] " << arg << " expects PRODUCT:VARIANT, got " << value << "\n";
                return 2;
            }
            variant_overrides[value] = (arg == "--enable-variant");
        } else if (arg == "--allowed-ip") {
            allowed_ip_cli = need_value(i, arg);
            allowed_ip_cli_set = true;
        } else if (arg == "--clear-allowed-ip") {
            clear_allowed_ip = true;
        } else if (arg == "--activation-code") {
            g_lic.activation_code = need_value(i, arg);
        } else if (arg == "--client-pub") {
            client_pub_path = need_value(i, arg);
        } else if (arg == "--unwrap-pub") {
            unwrap_pub_path = need_value(i, arg);
        } else if (arg == "--master-priv") {
            master_priv_cli = need_value(i, arg);
        } else if (arg == "--bind") {
            bind_ip = need_value(i, arg);
        } else if (arg == "--port") {
            const long p = std::strtol(need_value(i, arg).c_str(), nullptr, 10);
            if (p <= 0 || p > 65535) { std::cerr << "[-] Invalid --port\n"; return 2; }
            listen_port = static_cast<uint16_t>(p);
        } else if (arg == "--heartbeat-mode") {
                    const std::string value = need_value(i, arg);
                    if (value == "on") {HEARTBEAT_MODE = true;}
                    else if (value == "off") {HEARTBEAT_MODE = false;}
                    else { std::cerr << "[-] --heartbeat-mode expects on or off \n"; return 2; }   
        } else if (arg == "--max-token-ms") {
            const long v = std::strtol(need_value(i, arg).c_str(), nullptr, 10);
            if (v < 1 || v > 60000) { std::cerr << "[-] Invalid --max-token-ms\n"; return 2; }
            TOKEN_RESPONSE_MAX_MS = static_cast<uint32_t>(v);
        } else if (arg == "--token-strikes") {
            const long v = std::strtol(need_value(i, arg).c_str(), nullptr, 10);
            if (v < 1 || v > 100) { std::cerr << "[-] Invalid --token-strikes\n"; return 2; }
            TOKEN_HINT_STRIKES_MAX = static_cast<int>(v);
        } else if (arg == "--max-clients") {
            const long v = std::strtol(need_value(i, arg).c_str(), nullptr, 10);
            if (v < 1 || v > 100000) { std::cerr << "[-] Invalid --max-clients\n"; return 2; }
            MAX_CLIENTS = static_cast<int>(v);
        } else if (arg == "--max-sessions") {
            const long v = std::strtol(need_value(i, arg).c_str(), nullptr, 10);
            if (v < 1 || v > 4096) { std::cerr << "[-] Invalid --max-sessions\n"; return 2; }
            MAX_SESSIONS = static_cast<int>(v);
        } else if (arg == "--workers") {
            const long v = std::strtol(need_value(i, arg).c_str(), nullptr, 10);
            if (v < 1 || v > 256) { std::cerr << "[-] Invalid --workers\n"; return 2; }
            SERVER_WORKERS = static_cast<size_t>(v);
        } else if (arg == "--help" || arg == "-h") {
            std::cout << "Usage: " << argv[0] << " --products-dir PATH [options]\n"
                      << "  --enable-variant PRODUCT:VARIANT  (enable an explicit variant; default: all)\n"
                      << "  --disable-variant PRODUCT:VARIANT (disable one catalog variant)\n"
                      << "  --activation-code CODE             (or LIC_ACTIVATION_CODE env)\n"
                      << "  --master-priv PATH --client-pub PATH --unwrap-pub PATH\n"
                      << "  --allowed-ip IP | --clear-allowed-ip\n"
                      << "  --heartbeat-mode on|off (default off; Client-local config selects per-session heartbeat) \n"
                      << "  Nexus env: LIC_NEXUS_URL, LIC_NEXUS_REPOSITORY, LIC_NEXUS_USERNAME, LIC_NEXUS_PASSWORD\n"
                      << "  --bind IP --port N --max-clients N --max-sessions N --workers N\n";
            return 0;
        } else {
            std::cerr << "[-] Unknown option: " << arg << "\n";
            return 2;
        }
    }

    if (products_dir.empty()) {
        std::cerr << "[-] --products-dir is required\n";
        return 2;
    }
    if (g_lic.activation_code.empty()) {
        std::cerr << "[-] Set LIC_ACTIVATION_CODE or pass --activation-code. No activation code is hardcoded.\n";
        return 2;
    }

    // v5: Load dual public keys when provided
    auto load_pubkey = [](const std::string& path) -> EVP_PKEY* {
        if (path.empty()) return nullptr;
        FILE* f = fopen(path.c_str(), "r");
        if (!f) {
            std::cerr << "[-] Cannot open public key: " << path << "\n";
            return nullptr;
        }
        EVP_PKEY* p = PEM_read_PUBKEY(f, nullptr, nullptr, nullptr);
        fclose(f);
        if (!p) std::cerr << "[-] Failed to parse public key: " << path << "\n";
        return p;
    };

    if (!client_pub_path.empty()) {
        g_client_auth_pub = load_pubkey(client_pub_path);
        if (!g_client_auth_pub) return 1;
        std::cout << "[*] Loaded client AUTH public key: " << client_pub_path << "\n";
    }
    if (!unwrap_pub_path.empty()) {
        g_product_unwrap_pub = load_pubkey(unwrap_pub_path);
        if (!g_product_unwrap_pub) return 1;
        std::cout << "[*] Loaded product UNWRAP public key: " << unwrap_pub_path << "\n";
        g_use_rsa_unwrap = true;
    }
    if (g_client_auth_pub && g_product_unwrap_pub) {
        std::string fp1 = pubkey_fingerprint_hex(g_client_auth_pub);
        std::string fp2 = pubkey_fingerprint_hex(g_product_unwrap_pub);
        if (!fp1.empty() && fp1 == fp2) {
            std::cerr << "[SECURITY] client-pub and unwrap-pub are the SAME key. "
                         "Production requires two distinct token key objects.\n";
            return 1;
        }
        std::cout << "[*] Dual-key check OK (distinct fingerprints)\n";
    }

    const char* db_path = getenv("LICENSE_DB_PATH");
    if (!db_path || !*db_path) db_path = "license.db";
    if (!db_open(db_path)) {
        std::cerr << "[-] Failed to open license database\n";
        return 1;
    }
    std::cout << "[*] License database: " << db_path << " (SQLite; schema is PostgreSQL-portable)\n";

    if (load_license_state()) {
        std::cout << "[*] Restored license state from DB"
                  << " (enrolled=" << g_lic.enrolled
                  << ", revoked=" << g_lic.revoked
                  << ", activation_used=" << g_lic.activation_code_used
                  << ", allowed_ip=" << g_lic.allowed_ip << ")\n";
    } else {
        std::cout << "[*] No previous enrollment in DB – starting fresh.\n";
    }

    // Optional pre-provisioned hardware token public key (SPKI DER).
    // Only applied if state did not already restore a registered key.
    if (g_lic.registered_token_pub_der.empty()) {
        auto pre = read_file("allowed_token_pub.der");
        if (!pre.empty()) {
            g_lic.registered_token_pub_der = std::move(pre);
            std::cout << "[*] Loaded pre-provisioned token public key ("
                      << g_lic.registered_token_pub_der.size() << " bytes). "
                      << "First enrollment will require this exact key.\n";
        } else {
            std::cout << "[!] No allowed_token_pub.der found. First client token key will be trusted "
                         "(less secure – provision the real token key for production).\n";
        }
    }

    // Nexus is the binary source of truth. The server still loads the catalog
    // templates locally and preloads each selected release before listening.
    if (!load_nexus_settings_from_environment()) return 1;
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
        std::cerr << "[-] curl_global_init failed\n";
        return 1;
    }
    std::cout << "[*] Nexus repository: " << g_nexus.base_url
              << "/repository/" << g_nexus.repository << "\n";
    if (!load_product_catalog(products_dir, variant_overrides, g_catalog)) return 1;


    // Master private key: CLI --master-priv, else common locations
    FILE* priv_f = nullptr;
    std::string used_priv;
    std::vector<std::string> priv_try;
    if (!master_priv_cli.empty()) priv_try.push_back(master_priv_cli);
    priv_try.push_back("keys/server_master_priv.pem");
    priv_try.push_back("server_master_priv.pem");
    // Dedup while preserving order
    {
        std::vector<std::string> uniq;
        for (const auto& p : priv_try) {
            if (std::find(uniq.begin(), uniq.end(), p) == uniq.end())
                uniq.push_back(p);
        }
        priv_try.swap(uniq);
    }
    for (const auto& p : priv_try) {
        priv_f = fopen(p.c_str(), "r");
        if (priv_f) { used_priv = p; break; }
    }
    if (!priv_f) {
        std::cerr << "[-] server master private key not found!\n"
                  << "    Tried: server_master_priv.pem, keys/server_master_priv.pem\n"
                  << "    Or pass: --master-priv /path/to/server_master_priv.pem\n";
        return 1;
    }
    std::cout << "[*] Loading server master key: " << used_priv << "\n";
    EVP_PKEY* server_master_priv = PEM_read_PrivateKey(priv_f, nullptr, nullptr, nullptr);
    fclose(priv_f);
    if (!server_master_priv) {
        std::cerr << "[-] Failed to parse master private key: " << used_priv << "\n";
        return 1;
    }

    int srv_fd = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(listen_port);
    if (inet_pton(AF_INET, bind_ip.c_str(), &addr.sin_addr) != 1) {
        std::cerr << "[-] Invalid --bind address: " << bind_ip << "\n";
        return 1;
    }

    if (bind(srv_fd, (sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("[-] bind failed");
        return 1;
    }
    listen(srv_fd, 64);

    ThreadPool pool(8);

    std::cout << "=====================================================================\n";
    std::cout << "[*] Licensing v5.1 Multi-Product / Multi-Variant License Server\n";
    std::cout << "[*] Products directory : " << fs::canonical(products_dir).string() << "\n";
    std::cout << "[*] Catalog releases   : " << g_catalog.size() << "\n";
    std::cout << "[*] Listening          : " << bind_ip << ":" << listen_port << "\n";
    std::cout << "[*] Enrolled client cap: " << MAX_CLIENTS << "\n";
    std::cout << "[*] Active session cap : " << MAX_SESSIONS << "\n";
    std::cout << "[*] Thread workers     : " << SERVER_WORKERS << "\n";
    std::cout << "[*] Rate limit         : 30 new connections/minute/IP\n";
    std::cout << "[*] Token response cap : " << TOKEN_RESPONSE_MAX_MS << " ms / "
              << TOKEN_HINT_STRIKES_MAX << " strikes\n";
    std::cout << "[*] Session keys       : X25519 ECDH; per-connection\n";
    std::cout << "[*] Activation code    : configured (value not logged)\n";
    std::cout << "[*] Enabled catalog releases:\n";
    for (const auto& item : g_catalog) {
        const auto& p = *item.second;
        std::cout << "    - " << p.product_name << "/"
                  << (p.variant.empty() ? "-" : p.variant) << "/" << p.version << "\n";
    }
    std::cout << "=====================================================================\n";

    while (true) {
        sockaddr_in cli_addr{};
        socklen_t cli_len = sizeof(cli_addr);
        int cli_fd = accept(srv_fd, (sockaddr*)&cli_addr, &cli_len);
        if (cli_fd < 0) continue;

        timeval tv{30, 0};
        setsockopt(cli_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(cli_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        char ip_str[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &cli_addr.sin_addr, ip_str, sizeof(ip_str));
        std::string cip(ip_str);

        if (!g_rate_limiter.allow(cip)) {
            std::cout << "[RATE] Dropping connection from " << cip << "\n";
            close(cli_fd);
            continue;
        }

        pool.submit([cli_fd, cip, server_master_priv]() {
            handle_connection(cli_fd, cip, server_master_priv);
        });
    }
    return 0;
}
