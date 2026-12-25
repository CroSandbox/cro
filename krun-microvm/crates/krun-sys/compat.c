// Weak compatibility fallback implementations for libkrun FFI functions
// that may not be present in older versions of libkrun.dylib (e.g. Homebrew 1.19.4).

#include <errno.h>
#include <stddef.h>
#include <stdbool.h>

extern int krun_add_vsock_port(
    unsigned int ctx_id,
    unsigned int port,
    const char *c_filepath
);

extern int krun_add_disk3(
    unsigned int ctx_id,
    const char *block_id,
    const char *disk_path,
    unsigned int disk_format,
    bool read_only,
    bool direct_io,
    unsigned int sync_mode
);

extern int krun_add_virtiofs3(
    unsigned int ctx_id,
    const char *tag,
    const char *path,
    unsigned long long shm_size,
    bool read_only
);

__attribute__((weak))
int krun_add_disk4(
    unsigned int ctx_id,
    const char *block_id,
    const char *disk_path,
    unsigned int disk_format,
    bool read_only,
    bool direct_io,
    unsigned int sync_mode,
    bool parallel_reads,
    size_t read_pool_size
) {
    (void)parallel_reads;
    (void)read_pool_size;
    return krun_add_disk3(ctx_id, block_id, disk_path, disk_format, read_only, direct_io, sync_mode);
}

__attribute__((weak))
int krun_add_virtiofs4(
    unsigned int ctx_id,
    const char *tag,
    const char *path,
    unsigned long long shm_size,
    bool read_only,
    unsigned int cache_policy,
    unsigned int permission_semantics
) {
    (void)cache_policy;
    (void)permission_semantics;
    return krun_add_virtiofs3(ctx_id, tag, path, shm_size, read_only);
}

__attribute__((weak))
int krun_set_balloon_free_page_reporting_mode(unsigned int ctx_id, unsigned int mode) {
    (void)ctx_id;
    (void)mode;
    return 0;
}

__attribute__((weak))
int krun_has_feature(unsigned long long feature) {
    (void)feature;
    return 1;
}

__attribute__((weak))
int krun_get_max_vcpus(void) {
    return 32;
}

__attribute__((weak))
int krun_set_reset_exit_code(unsigned int ctx_id, unsigned char code) {
    (void)ctx_id;
    (void)code;
    return 0;
}

__attribute__((weak))
int krun_set_gpu_render_server_fd(unsigned int ctx_id, int render_server_fd) {
    (void)ctx_id;
    (void)render_server_fd;
    return -ENOSYS;
}

__attribute__((weak))
int krun_set_nested_virt(unsigned int ctx_id, bool enabled) {
    (void)ctx_id;
    (void)enabled;
    return -ENOSYS;
}

__attribute__((weak))
int krun_add_vsock_port2(
    unsigned int ctx_id,
    unsigned int port,
    const char *c_filepath,
    bool listen
) {
    if (listen) {
        return -ENOSYS;
    }
    return krun_add_vsock_port(ctx_id, port, c_filepath);
}

__attribute__((weak))
int krun_disable_implicit_vsock(unsigned int ctx_id) {
    (void)ctx_id;
    return -ENOSYS;
}

__attribute__((weak))
int krun_add_vsock(unsigned int ctx_id, unsigned int tsi_features) {
    (void)ctx_id;
    (void)tsi_features;
    return -ENOSYS;
}

__attribute__((weak))
int krun_set_tee_config_file(unsigned int ctx_id, const char *filepath) {
    (void)ctx_id;
    (void)filepath;
    return -ENOSYS;
}

