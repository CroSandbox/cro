// Mock stub implementation of libkrun C FFI for build and test environments
// where libkrun is not natively installed.

int krun_create_ctx(void) {
    return 0;
}

int krun_free_ctx(unsigned int ctx_id) {
    (void)ctx_id;
    return 0;
}

int krun_set_vm_config(unsigned int ctx_id, unsigned char num_vcpus, unsigned int ram_mib) {
    (void)ctx_id;
    (void)num_vcpus;
    (void)ram_mib;
    return 0;
}

int krun_set_root(unsigned int ctx_id, const char *root_path) {
    (void)ctx_id;
    (void)root_path;
    return 0;
}

int krun_set_exec(
    unsigned int ctx_id,
    const char *exec_path,
    const char *const *argv,
    const char *const *envp
) {
    (void)ctx_id;
    (void)exec_path;
    (void)argv;
    (void)envp;
    return 0;
}

int krun_set_workdir(unsigned int ctx_id, const char *workdir) {
    (void)ctx_id;
    (void)workdir;
    return 0;
}

int krun_set_env(unsigned int ctx_id, const char *const *env) {
    (void)ctx_id;
    (void)env;
    return 0;
}

int krun_set_port_map(unsigned int ctx_id, const char *const *port_map) {
    (void)ctx_id;
    (void)port_map;
    return 0;
}

int krun_set_console_output(unsigned int ctx_id, const char *filepath) {
    (void)ctx_id;
    (void)filepath;
    return 0;
}

int krun_set_log_level(unsigned int level) {
    (void)level;
    return 0;
}

int krun_set_rlimits(unsigned int ctx_id, const char *rlimits) {
    (void)ctx_id;
    (void)rlimits;
    return 0;
}

int krun_set_gpu_options(unsigned int ctx_id, unsigned int virgl_flags) {
    (void)ctx_id;
    (void)virgl_flags;
    return 0;
}

int krun_set_gpu_options2(unsigned int ctx_id, unsigned int virgl_flags, unsigned long long shm_size) {
    (void)ctx_id;
    (void)virgl_flags;
    (void)shm_size;
    return 0;
}

int krun_add_virtiofs(unsigned int ctx_id, const char *tag, const char *path) {
    (void)ctx_id;
    (void)tag;
    (void)path;
    return 0;
}

int krun_add_virtiofs2(
    unsigned int ctx_id,
    const char *tag,
    const char *path,
    unsigned int flags
) {
    (void)ctx_id;
    (void)tag;
    (void)path;
    (void)flags;
    return 0;
}

int krun_add_net_unixstream(
    unsigned int ctx_id,
    const char *c_path,
    int fd,
    unsigned char *c_mac,
    unsigned int features,
    unsigned int flags
) {
    (void)ctx_id;
    (void)c_path;
    (void)fd;
    (void)c_mac;
    (void)features;
    (void)flags;
    return 0;
}

int krun_add_vsock_port(unsigned int ctx_id, unsigned int port, const char *path) {
    (void)ctx_id;
    (void)port;
    (void)path;
    return 0;
}

_Bool krun_check_nested_virt(void) {
    return 0;
}

int krun_add_disk(unsigned int ctx_id, const char *block_id, const char *disk_path, _Bool read_only) {
    (void)ctx_id; (void)block_id; (void)disk_path; (void)read_only;
    return 0;
}

int krun_set_kernel(unsigned int ctx_id, const char *kernel_path, unsigned int kernel_format, const char *initramfs, const char *cmdline) {
    (void)ctx_id; (void)kernel_path; (void)kernel_format; (void)initramfs; (void)cmdline;
    return 0;
}

int krun_set_firmware(unsigned int ctx_id, const char *firmware_path) {
    (void)ctx_id; (void)firmware_path;
    return 0;
}

int krun_disable_implicit_console(unsigned int ctx_id) {
    (void)ctx_id;
    return 0;
}

int krun_add_serial_console_default(unsigned int ctx_id, int input_fd, int output_fd) {
    (void)ctx_id; (void)input_fd; (void)output_fd;
    return 0;
}

int krun_start_enter(unsigned int ctx_id) {
    (void)ctx_id;
    return 0;
}

int krun_get_shutdown_eventfd(unsigned int ctx_id) {
    (void)ctx_id;
    return -1;
}

int krun_add_disk2(unsigned int ctx_id, const char *block_id, const char *disk_path, unsigned int disk_format, _Bool read_only) {
    (void)ctx_id; (void)block_id; (void)disk_path; (void)disk_format; (void)read_only;
    return 0;
}

int krun_add_disk3(unsigned int ctx_id, const char *block_id, const char *disk_path, unsigned int disk_format, _Bool read_only, _Bool direct_io, unsigned int sync_mode) {
    (void)ctx_id; (void)block_id; (void)disk_path; (void)disk_format; (void)read_only; (void)direct_io; (void)sync_mode;
    return 0;
}

int krun_add_disk4(
    unsigned int ctx_id,
    const char *block_id,
    const char *disk_path,
    unsigned int disk_format,
    _Bool read_only,
    _Bool direct_io,
    unsigned int sync_mode,
    _Bool parallel_reads,
    unsigned long read_pool_size
) {
    (void)ctx_id; (void)block_id; (void)disk_path; (void)disk_format; (void)read_only; (void)direct_io; (void)sync_mode; (void)parallel_reads; (void)read_pool_size;
    return 0;
}

int krun_add_virtiofs3(unsigned int ctx_id, const char *tag, const char *path, unsigned long long shm_size, _Bool read_only) {
    (void)ctx_id; (void)tag; (void)path; (void)shm_size; (void)read_only;
    return 0;
}

int krun_add_virtiofs4(
    unsigned int ctx_id,
    const char *tag,
    const char *path,
    unsigned long long shm_size,
    _Bool read_only,
    unsigned int cache_policy,
    unsigned int permission_semantics
) {
    (void)ctx_id; (void)tag; (void)path; (void)shm_size; (void)read_only; (void)cache_policy; (void)permission_semantics;
    return 0;
}

int krun_set_balloon_free_page_reporting_mode(unsigned int ctx_id, unsigned int mode) {
    (void)ctx_id; (void)mode;
    return 0;
}

int krun_fs_add_overlay_file(unsigned int ctx_id, const char *fs_tag, const char *path, const unsigned char *data, unsigned long data_len, unsigned int mode, _Bool one_shot) {
    (void)ctx_id; (void)fs_tag; (void)path; (void)data; (void)data_len; (void)mode; (void)one_shot;
    return 0;
}

int krun_fs_add_overlay_dir(unsigned int ctx_id, const char *fs_tag, const char *path, unsigned int mode) {
    (void)ctx_id; (void)fs_tag; (void)path; (void)mode;
    return 0;
}

int krun_set_smbios_oem_strings(unsigned int ctx_id, const char *const oem_strings[]) {
    (void)ctx_id; (void)oem_strings;
    return 0;
}

int krun_has_feature(unsigned long long feature) {
    (void)feature;
    return 1;
}

int krun_get_max_vcpus(void) {
    return 32;
}

int krun_set_reset_exit_code(unsigned int ctx_id, unsigned char code) {
    (void)ctx_id; (void)code;
    return 0;
}

int krun_set_gpu_render_server_fd(unsigned int ctx_id, int render_server_fd) {
    (void)ctx_id; (void)render_server_fd;
    return 0;
}

int krun_set_nested_virt(unsigned int ctx_id, _Bool enabled) {
    (void)ctx_id; (void)enabled;
    return 0;
}

int krun_add_vsock_port2(unsigned int ctx_id, unsigned int port, const char *path, _Bool listen) {
    (void)ctx_id; (void)port; (void)path; (void)listen;
    return 0;
}

int krun_disable_implicit_vsock(unsigned int ctx_id) {
    (void)ctx_id;
    return 0;
}

int krun_add_vsock(unsigned int ctx_id, unsigned int tsi_features) {
    (void)ctx_id; (void)tsi_features;
    return 0;
}

int krun_set_tee_config_file(unsigned int ctx_id, const char *filepath) {
    (void)ctx_id; (void)filepath;
    return 0;
}

