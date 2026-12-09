// C interface to the sshush Rust core. Matches core/src/ffi.rs.
//
// - Strings are NUL-terminated UTF-8. Strings returned by sshush_* functions must
//   be freed with sshush_string_free().
// - Results are JSON: {"ok": <value>} or {"error": "<message>"}.
// - Callbacks may be called from any thread, concurrently, and may block.

#ifndef SSHUSH_H
#define SSHUSH_H

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SshushAgent SshushAgent;

typedef struct {
    void *ctx;
    // ML-KEM-768 decapsulation + P-256 ECDH with this Mac's Secure Enclave
    // keys. Writes 32 bytes to each output. Returns 0 on success.
    int32_t (*decapsulate)(void *ctx,
                           const uint8_t *ml_kem_ct, size_t ml_kem_ct_len,
                           const uint8_t *p256_point, size_t p256_point_len,
                           const char *reason,
                           uint8_t *out_ml_kem, uint8_t *out_p256);
    // Returns JSON CallerInfo (freed with free_string), or NULL to keep
    // base_json (the core's own process-table lookup).
    char *(*caller_info)(void *ctx, int32_t pid, const char *base_json);
    // Returns the answer as JSON, freed with free_string (NULL = deny):
    // {"answer":"deny"} | {"answer":"once"} |
    // {"answer":"remember","who":"session"|"app","this_repo":bool,"seconds":N|null} |
    // {"answer":"unavailable"}  (no prompt could be shown: screen locked, user switched away)
    char *(*approve)(void *ctx, const char *request_json);
    void (*notify)(void *ctx, const char *event_json);
    void (*free_string)(void *ctx, char *s);
    // Session key: a hardware key pair needing no Touch ID, kept in memory
    // until the keys lock. After one Touch ID unlock the core re-wraps SSH
    // keys to it, so signatures decrypt in hardware with no prompt and no
    // plaintext kept. Writes the 1249-byte public key (creating the session
    // key if needed) and returns its length, or 0 for "no session keys".
    size_t (*session_public_key)(void *ctx, uint8_t *out, size_t out_len);
    // Like decapsulate, with the session key; never prompts.
    int32_t (*session_decapsulate)(void *ctx,
                                   const uint8_t *ml_kem_ct, size_t ml_kem_ct_len,
                                   const uint8_t *p256_point, size_t p256_point_len,
                                   uint8_t *out_ml_kem, uint8_t *out_p256);
    // Sign with a hardware-resident key (Secure Enclave now; YubiKey next).
    // request_json: {"key_id","key_name","key":HardwareKey,"algorithm",
    // "data":base64 message (the device hashes it per algorithm),"reason",
    // "unlock":bool (first use since the keys locked: do the key's
    // per_unlock interaction, e.g. Touch ID, before signing)}.
    // Returns JSON freed with free_string:
    //   {"signature":"<base64 raw>"}  (ECDSA: r||s, each field-size big-endian)
    // | {"error":"...","kind":"unavailable"|"cancelled"|"failed"}
    char *(*hardware_sign)(void *ctx, const char *request_json);
    // Whether a hardware key's device is present right now. key_json is a
    // HardwareKey {"kind","handle","device","interaction"}. Must be quick.
    bool (*hardware_available)(void *ctx, const char *key_json);
} SshushPlatform;

// device_public_key: ML-KEM-768 encapsulation key (1184 bytes) followed by
// the uncompressed P-256 point (65 bytes).
SshushAgent *sshush_agent_start(const char *data_dir,
                        const char *socket_path,
                        const uint8_t *device_public_key, size_t device_public_key_len,
                        SshushPlatform platform,
                        char **error_out);
void sshush_agent_stop(SshushAgent *agent);
void sshush_agent_lock_all(const SshushAgent *agent);
char *sshush_agent_list_keys(const SshushAgent *agent);
char *sshush_agent_status(const SshushAgent *agent);
// {"ok": [ApprovalInfo]}: remembered approvals that are still active.
char *sshush_agent_list_approvals(const SshushAgent *agent);
// Forget one remembered approval, or all of them when id is 0.
bool sshush_agent_revoke_approval(const SshushAgent *agent, uint64_t id);
char *sshush_agent_import_openssh(const SshushAgent *agent, const char *pem,
                              const char *passphrase, const char *name,
                              const char *source);
// New Ed25519 key; comment (may be NULL) goes in the public key.
char *sshush_agent_generate_key(const SshushAgent *agent, const char *name, const char *comment);
// Register a hardware-resident key the app created. request_json:
// {"name","comment","algorithm":"ecdsa-sha2-nistp256","public_key":base64 SEC1 point,
//  "hardware":{"kind":"secure_enclave","handle":"...","device":"...",
//              "interaction":{"per_unlock":["user_presence"],"per_signature":[]}}}
// Returns {"ok": KeyInfo}.
char *sshush_agent_add_hardware_key(const SshushAgent *agent, const char *request_json);
// Fails for hardware keys (KeyInfo.exportable == false).
char *sshush_agent_export_openssh(const SshushAgent *agent, const char *key_id,
                              const char *passphrase);
char *sshush_agent_delete_key(const SshushAgent *agent, const char *key_id);
// name and policy_json (a KeyPolicy) may each be NULL to leave unchanged.
char *sshush_agent_update_key(const SshushAgent *agent, const char *key_id,
                          const char *name, const char *policy_json);
// ssh config integration. SSHush regenerates ~/.sshush/ssh_config on every
// key/server change; sshush_agent_ssh_setup adds/removes its Include at the top of
// ~/.ssh/config. Both return {"ok": SetupStatus}.
char *sshush_agent_ssh_setup_status(const SshushAgent *agent);
char *sshush_agent_ssh_setup(const SshushAgent *agent, bool enable);
char *sshush_device_recipient(const uint8_t *bytes, size_t len);
void sshush_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif
